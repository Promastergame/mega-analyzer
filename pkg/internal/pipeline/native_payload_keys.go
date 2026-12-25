package pipeline

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// JNI libraries are parsed as data, never loaded. Candidate order is bounded;
// it does not claim to reconstruct function-level string concatenation.
func nativePayloadKeyCandidates(root string) [][]byte {
	var keys [][]byte
	seenKeys, seenELF := map[string]bool{}, map[[32]byte]bool{}
	visited := 0
	_ = filepath.WalkDir(filepath.Join(root, "lib"), func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if visited >= 64 || len(keys) >= 16384 {
			return filepath.SkipAll
		}
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".so") {
			return nil
		}
		visited++
		data, err := readEmbeddedCodeFile(path, 32<<10)
		if err != nil {
			return nil
		}
		sum := sha256.Sum256(data)
		if seenELF[sum] {
			return nil
		}
		seenELF[sum] = true
		fragments := nativeJNIKeyFragments(data)
		add := func(s string) {
			if len(s) >= 4 && len(s) <= 96 && !seenKeys[s] && len(keys) < 16384 {
				seenKeys[s] = true
				keys = append(keys, []byte(s))
			}
		}
		for _, a := range fragments {
			add(a)
			for _, b := range fragments {
				add(a + b)
				for _, c := range fragments {
					add(a + b + c)
				}
			}
		}
		return nil
	})
	return keys
}

func nativeJNIKeyFragments(data []byte) []string {
	if len(data) > 32<<10 {
		return nil
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	defer f.Close()
	syms, err := f.DynamicSymbols()
	if err != nil {
		return nil
	}
	jni, namedKey, concat := 0, false, false
	for _, sym := range syms {
		if strings.HasPrefix(sym.Name, "Java_") && sym.Section != elf.SHN_UNDEF {
			jni++
			name := strings.ToLower(sym.Name)
			for _, marker := range []string{"key", "secret", "pass", "token"} {
				namedKey = namedKey || strings.Contains(name, marker)
			}
		}
		if sym.Section == elf.SHN_UNDEF {
			switch sym.Name {
			case "strcat", "__strcat_chk", "memcpy", "__memcpy_chk":
				concat = true
			}
		}
	}
	if !concat || jni == 0 || (!namedKey && jni >= 5) {
		return nil
	}
	section := f.Section(".rodata")
	if section == nil || section.Size > 16<<10 {
		return nil
	}
	rodata, err := section.Data()
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, raw := range bytes.Split(rodata, []byte{0}) {
		if len(raw) < 3 || len(raw) > 48 {
			continue
		}
		printable := true
		for _, b := range raw {
			if b < 0x21 || b > 0x7e {
				printable = false
				break
			}
		}
		s := string(raw)
		if printable && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
		if len(out) >= 24 {
			break
		}
	}
	return out
}

func recoverRepeatingXORContainer(data []byte, keys [][]byte) []byte {
	if len(data) < 64 {
		return nil
	}
	decodedBytes := 0
	for _, key := range keys {
		if len(key) == 0 {
			continue
		}
		var head [64]byte
		for i := range head {
			head[i] = data[i] ^ key[i%len(key)]
		}
		zipMagic := bytes.HasPrefix(head[:], []byte("PK\x03\x04"))
		dexMagic := bytes.HasPrefix(head[:], []byte("dex\n"))
		gzipMagic := bytes.HasPrefix(head[:], []byte{0x1f, 0x8b, 8})
		if !zipMagic && !dexMagic && !gzipMagic {
			continue
		}
		if zipMagic && !plausibleXORZIPHeader(head[:], len(data)) {
			continue
		}
		if len(data) > (256<<20)-decodedBytes {
			return nil
		}
		decodedBytes += len(data)
		decoded := make([]byte, len(data))
		for i := range data {
			decoded[i] = data[i] ^ key[i%len(key)]
		}
		if gzipMagic {
			r, err := gzip.NewReader(bytes.NewReader(decoded))
			if err != nil {
				continue
			}
			body, err := io.ReadAll(io.LimitReader(r, (64<<20)+1))
			r.Close()
			if err != nil || len(body) > 64<<20 {
				continue
			}
			if validateEmbeddedDEX(body) || verifiedRecoveredAPK(body) {
				return body
			}
			continue
		}
		if dexMagic && validateEmbeddedDEX(decoded) {
			return decoded
		}
		if zipMagic && verifiedRecoveredAPK(decoded) {
			return decoded
		}
	}
	return nil
}

func plausibleXORZIPHeader(head []byte, size int) bool {
	version := binary.LittleEndian.Uint16(head[4:6])
	method := binary.LittleEndian.Uint16(head[8:10])
	nameSize := int(binary.LittleEndian.Uint16(head[26:28]))
	extraSize := int(binary.LittleEndian.Uint16(head[28:30]))
	if version > 63 || (method != zip.Store && method != zip.Deflate) || nameSize == 0 ||
		30+nameSize+extraSize > size || uint64(binary.LittleEndian.Uint32(head[18:22])) > uint64(size) {
		return false
	}
	// A key sharing the first fragment can match PK and still have the wrong
	// length/order. Reject invalid filename encodings before allocating the
	// whole payload; the final central-directory/CRC checks remain decisive.
	name := head[30:min(len(head), 30+nameSize)]
	for len(name) > 0 {
		r, n := utf8.DecodeRune(name)
		if r == utf8.RuneError && n == 1 {
			if nameSize > len(head)-30 && len(name) < utf8.UTFMax && !utf8.FullRune(name) {
				break
			}
			return false
		}
		if r < 0x20 || r == 0x7f {
			return false
		}
		name = name[n:]
	}
	return true
}

// Validate central-directory structure AND CRC-checked core content. A four-byte
// magic match alone must never turn an arbitrary encrypted asset into code.
func verifiedRecoveredAPK(data []byte) bool {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) > 16384 {
		return false
	}
	manifest, dex := false, false
	budget := uint64(64 << 20)
	for _, file := range z.File {
		isManifest := file.Name == "AndroidManifest.xml"
		isDEX := !strings.Contains(file.Name, "/") && strings.HasPrefix(file.Name, "classes") && strings.HasSuffix(file.Name, ".dex")
		if (!isManifest && !isDEX) || file.UncompressedSize64 > budget {
			continue
		}
		budget -= file.UncompressedSize64
		r, err := file.Open()
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(r, (64<<20)+1))
		r.Close()
		if err != nil || len(body) > 64<<20 {
			continue
		}
		if isManifest {
			manifest = len(body) > 8
		}
		if isDEX {
			dex = dex || validateEmbeddedDEX(body)
		}
		if manifest && dex {
			return true
		}
	}
	return false
}
