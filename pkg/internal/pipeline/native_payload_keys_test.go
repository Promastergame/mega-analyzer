package pipeline

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func keyGetterELFFixture() []byte {
	data := make([]byte, 1024)
	copy(data, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	le := binary.LittleEndian
	le.PutUint16(data[16:], 3)
	le.PutUint16(data[18:], 62)
	le.PutUint32(data[20:], 1)
	le.PutUint64(data[40:], 64)
	le.PutUint16(data[52:], 64)
	le.PutUint16(data[58:], 64)
	le.PutUint16(data[60:], 5)
	le.PutUint16(data[62:], 1)
	names := "\x00.shstrtab\x00.dynstr\x00.dynsym\x00.rodata\x00"
	copy(data[400:], names)
	dynstr := "\x00Java_test_Loader_getSecretKey\x00__strcat_chk\x00"
	copy(data[480:], dynstr)
	rodata := "\x00alphaKey\x00betaPart\x00omegaEnd\x00test.package.name\x00"
	copy(data[720:], rodata)
	section := func(index, name, kind, offset, size, link, entry uint64) {
		at := 64 + index*64
		le.PutUint32(data[at:], uint32(name))
		le.PutUint32(data[at+4:], uint32(kind))
		le.PutUint64(data[at+24:], offset)
		le.PutUint64(data[at+32:], size)
		le.PutUint32(data[at+40:], uint32(link))
		le.PutUint64(data[at+56:], entry)
	}
	section(1, 1, 3, 400, uint64(len(names)), 0, 0)
	section(2, 11, 3, 480, uint64(len(dynstr)), 0, 0)
	section(3, 19, 11, 600, 72, 2, 24)
	section(4, 27, 1, 720, uint64(len(rodata)), 0, 0)
	le.PutUint32(data[624:], 1)
	data[628] = 0x12
	le.PutUint16(data[630:], 4)
	le.PutUint32(data[648:], uint32(bytes.Index([]byte(dynstr), []byte("__strcat_chk"))))
	data[652] = 0x12
	return data
}

func TestNativeJNIFragmentsRecoverVerifiedAPK(t *testing.T) {
	root := t.TempDir()
	lib := filepath.Join(root, "lib", "x86_64")
	if err := os.MkdirAll(lib, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, "libfixture.so"), keyGetterELFFixture(), 0644); err != nil {
		t.Fatal(err)
	}
	keys := nativePayloadKeyCandidates(root)
	key := []byte("alphaKeybetaPartomegaEnd")
	want := embeddedTestZIP(t)
	cipher := make([]byte, len(want))
	for i, b := range want {
		cipher[i] = b ^ key[i%len(key)]
	}
	if got := recoverRepeatingXORContainer(cipher, keys); !bytes.Equal(got, want) {
		t.Fatalf("native fragments did not recover verified APK (%d candidates)", len(keys))
	}
	if recoverRepeatingXORContainer(cipher, [][]byte{[]byte("wrong")}) != nil {
		t.Fatal("wrong key accepted")
	}
	fake := append([]byte("PK\x03\x04"), make([]byte, 256)...)
	for i := range fake {
		fake[i] ^= key[i%len(key)]
	}
	if recoverRepeatingXORContainer(fake, keys) != nil {
		t.Fatal("magic-only false positive")
	}
	if nativeJNIKeyFragments([]byte("not ELF alphaKey")) != nil {
		t.Fatal("non-ELF accepted")
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(want); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	packed := compressed.Bytes()
	for i := range packed {
		packed[i] ^= key[i%len(key)]
	}
	if got := recoverRepeatingXORContainer(packed, keys); !bytes.Equal(got, want) {
		t.Fatal("XOR+gzip container lost")
	}
}

// Optional local corpus regression: no sample bytes or recovered keys are stored
// in the repository. The complete path is supplied only by the local test run.
func TestNativeJNIRealAPKRecovery(t *testing.T) {
	path := os.Getenv("MEGA_NATIVE_PAYLOAD_APK")
	if path == "" {
		t.Skip("local static corpus test")
	}
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	root := t.TempDir()
	var blob []byte
	for _, file := range z.File {
		if file.Name != "assets/onnx_model.bin" && file.Name != "lib/x86_64/libpayload.so" {
			continue
		}
		r, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		if file.Name == "assets/onnx_model.bin" {
			blob = data
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(file.Name))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	keys := nativePayloadKeyCandidates(root)
	got := recoverRepeatingXORContainer(blob, keys)
	if hash := fmt.Sprintf("%x", sha256.Sum256(got)); hash != "32c44518ca06e756a65af09ce03dc71416ad5dd3fd82652f3b7eb5bdc8b9d15b" {
		t.Fatalf("unexpected recovered SHA %s (%d keys)", hash, len(keys))
	}
	content, err := readEmbeddedAPKBudget(got, 64<<20, 64<<20, 8192)
	if err != nil || len(content.dex) != 4 {
		t.Fatalf("full stage inventory: %v / %+v", err, content)
	}
	t.Logf("recovered SHA-verified APK, %d DEX, archive=%+v", len(content.dex), content.archive)
	// Feed the same library and blob through the public pipeline recovery path.
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "onnx_model.bin"), blob, 0644); err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{result: types.NewAnalysisResult(root), fogKeys: newFogKeyRegistry()}
	if recovered := p.recoverEncryptedPayloads(); len(recovered) != 1 || !bytes.Equal(recovered[0].data, got) {
		t.Fatal("asset recovery did not enqueue native-key payload")
	}
}
