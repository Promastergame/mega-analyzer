package apkloader

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func malformedZIP64APK(t *testing.T) (string, []byte) {
	t.Helper()
	var buffer bytes.Buffer
	w := zip.NewWriter(&buffer)
	for _, entry := range []struct{ name, body string }{
		{"assets/dexopt/empty", ""},
		{"AndroidManifest.xml", `<manifest package="example.zip64"/>`},
		{"classes.dex", "dex\n035\x00 readable canonical code"},
		{"okhttp3/internal/padding.class", "padding"},
	} {
		h := &zip.FileHeader{Name: entry.name, Method: zip.Store, CRC32: crc32.ChecksumIEEE([]byte(entry.body)),
			CompressedSize64: uint64(len(entry.body)), UncompressedSize64: uint64(len(entry.body))}
		if entry.name == "assets/dexopt/empty" || strings.HasSuffix(entry.name, ".class") {
			h.Extra = []byte{1, 0, 1, 0, 0xe9}
		}
		out, err := w.CreateRaw(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := out.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data := buffer.Bytes()
	eocd := len(data) - 22
	cd := int(binary.LittleEndian.Uint32(data[eocd+16:]))
	if string(data[cd:cd+4]) != "PK\x01\x02" {
		t.Fatal("fixture central directory missing")
	}
	// Only CD sizes lie. The matching unencrypted STORE local header is
	// independently verifiable as empty and followed by the real manifest.
	binary.LittleEndian.PutUint32(data[cd+20:], ^uint32(0))
	binary.LittleEndian.PutUint32(data[cd+24:], ^uint32(0))
	file := filepath.Join(t.TempDir(), "malformed.apk")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	return file, append([]byte(nil), data...)
}

func TestZIP64RecoveryExtractsCanonicalCodeAndRetainsEvidence(t *testing.T) {
	file, original := malformedZIP64APK(t)
	dest := t.TempDir()
	e := NewExtractor()
	if err := e.extractZipSafe(context.Background(), file, dest); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"AndroidManifest.xml", "classes.dex", "assets/dexopt/empty"} {
		body, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		if name == "classes.dex" && string(body) != "dex\n035\x00 readable canonical code" {
			t.Fatalf("canonical DEX changed: %q", body)
		}
		if name == "assets/dexopt/empty" && len(body) != 0 {
			t.Fatal("verified empty entry gained data")
		}
	}
	for _, code := range []string{"ARCHIVE_MALFORMED_ZIP64_EXTRA_RECOVERED", "ARCHIVE_EMPTY_ZIP64_ENTRIES_RECOVERED"} {
		found := false
		for _, f := range e.GetFindings() {
			found = found || strings.Contains(f.Payload, code)
		}
		if !found {
			t.Fatalf("missing %s: %+v", code, e.GetFindings())
		}
	}
	if len(e.GetFindings()) != 1 || len(e.GetFindings()[0].Reason) > 220 || strings.Contains(e.GetFindings()[0].Reason, "assets/") {
		t.Fatalf("ZIP64 recovery was duplicated or expanded into the description: %+v", e.GetFindings())
	}
	info := InspectAPKArchive(file)
	if info == nil || info.MalformedZIP64ExtraEntries != 2 || info.EmptyZIP64Entries != 1 || info.DEXEntries != 1 {
		t.Fatalf("recovery inventory lost: %+v", info)
	}
	after, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(after, original) {
		t.Fatal("source APK changed", err)
	}
}

func TestZIP64RecoveryMalwareBazaarSample(t *testing.T) {
	file := os.Getenv("MEGA_ZIP64_APK_SAMPLE")
	if file == "" {
		t.Skip("set MEGA_ZIP64_APK_SAMPLE for static sample regression")
	}
	dest := t.TempDir()
	e := NewExtractor()
	if err := e.extractZip(context.Background(), file, dest, true); err != nil {
		t.Fatal(err)
	}
	info := InspectAPKArchive(file)
	if info == nil || info.Files != 6041 || info.MalformedZIP64ExtraEntries != 241 || info.EmptyZIP64Entries != 220 || info.DEXEntries != 9 {
		t.Fatalf("unexpected sample inventory: %+v", info)
	}
	for _, name := range []string{"AndroidManifest.xml", "classes.dex", "classes2.dex", "classes3.dex", "classes7.dex", "classes8.dex", "classes9.dex", "classes10.dex", "classes11.dex", "classes12.dex"} {
		if stat, err := os.Stat(filepath.Join(dest, name)); err != nil || stat.Size() == 0 {
			t.Fatalf("canonical code/manifest missing: %s (%v)", name, err)
		}
	}
	native, err := filepath.Glob(filepath.Join(dest, "lib", "arm64-v8a", "*.so"))
	if err != nil || len(native) != 5 {
		t.Fatalf("native inventory lost: %v (%v)", native, err)
	}
}
