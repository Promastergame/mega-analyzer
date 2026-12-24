package apkloader

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPKManifestRecoveryFromUntrustedZIPMetadata(t *testing.T) {
	for _, stored := range []bool{false, true} {
		for _, mode := range []string{"crc", "method", "sizes", "encrypted_crc"} {
			t.Run(mode+map[bool]string{false: "_deflate", true: "_stored"}[stored], func(t *testing.T) {
				manifest := `<manifest package="com.example"><uses-permission name="android.permission.INTERNET"/></manifest>`
				var buf bytes.Buffer
				w := zip.NewWriter(&buf)
				method := uint16(zip.Deflate)
				if stored {
					method = zip.Store
				}
				f, err := w.CreateHeader(&zip.FileHeader{Name: "AndroidManifest.xml", Method: method})
				if err != nil {
					t.Fatal(err)
				}
				_, _ = f.Write([]byte(manifest))
				code, _ := w.Create("classes.dex")
				_, _ = code.Write([]byte("preserved code"))
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				data := buf.Bytes()
				central := bytes.Index(data, []byte{'P', 'K', 1, 2})
				switch mode {
				case "crc":
					data[central+16] ^= 0xff
				case "method":
					binary.LittleEndian.PutUint16(data[central+10:], 99)
					binary.LittleEndian.PutUint16(data[8:], 99)
				case "sizes":
					binary.LittleEndian.PutUint32(data[central+20:], 2)
					binary.LittleEndian.PutUint32(data[central+24:], 0xffffffff)
					binary.LittleEndian.PutUint32(data[18:], 1)
					binary.LittleEndian.PutUint32(data[22:], 0xffffffff)
				case "encrypted_crc":
					data[central+8] |= 1
					data[6] |= 1
					data[central+16] ^= 0xff
				}
				root := testutil.TempDir(t)
				input, dest := filepath.Join(root, "input.apk"), filepath.Join(root, "out")
				if err := os.WriteFile(input, data, 0600); err != nil {
					t.Fatal(err)
				}
				e := NewExtractor()
				if err := e.extractZip(context.Background(), input, dest, true); err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(filepath.Join(dest, "AndroidManifest.xml"))
				if err != nil || string(got) != manifest {
					t.Fatalf("manifest not recovered: %q (%v)", got, err)
				}
				if e.SkippedAPKEntries() != 0 {
					t.Fatalf("recovered manifest counted as unavailable: %d", e.SkippedAPKEntries())
				}
				if len(e.Findings) != 1 || !strings.Contains(e.Findings[0].Reason, "ARCHIVE_MANIFEST_ENTRY_RECOVERED") || !strings.Contains(e.Findings[0].Reason, "AndroidManifest.xml") {
					t.Fatalf("missing recovery evidence: %+v", e.Findings)
				}
			})
		}
	}
}

func TestManifestRecoveryRejectsOpaqueAndTruncatedData(t *testing.T) {
	for _, body := range [][]byte{[]byte("opaque ciphertext"), []byte("<manifest><application>"), []byte("<other/>"), []byte("<manifest/>junk"), axml.MinimalManifestXML()[:100]} {
		if validRecoveredManifest(body) {
			t.Fatalf("accepted non-manifest/truncated bytes: %q", body)
		}
	}
}

func TestRecoveredArchiveEvidenceNamesEntriesAndDestinations(t *testing.T) {
	name := "assets/" + strings.Repeat("long-directory/", 23) + "payload.bin"
	data := securityZIP(t, map[string]string{name: "contents", "assets/hidden.bin": "clear bytes"})
	for off := bytes.Index(data, []byte{'P', 'K', 1, 2}); off >= 0; {
		n := int(binary.LittleEndian.Uint16(data[off+28:]))
		x := int(binary.LittleEndian.Uint16(data[off+30:]))
		c := int(binary.LittleEndian.Uint16(data[off+32:]))
		if string(data[off+46:off+46+n]) == "assets/hidden.bin" {
			data[off+8] |= 1
		}
		next := off + 46 + n + x + c
		if next+4 > len(data) || !bytes.Equal(data[next:next+4], []byte{'P', 'K', 1, 2}) {
			break
		}
		off = next
	}
	root := testutil.TempDir(t)
	input := filepath.Join(root, "input.apk")
	if err := os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
	e := NewExtractor()
	if err := e.extractZip(context.Background(), input, filepath.Join(root, "out"), true); err != nil {
		t.Fatal(err)
	}
	var fake, relocated bool
	for _, f := range e.Findings {
		if strings.Contains(f.Reason, "ARCHIVE_FAKE_ENCRYPTED_ENTRY_RECOVERED") {
			fake = strings.Contains(f.Reason, "assets/hidden.bin")
		}
		if strings.Contains(f.Reason, "ARCHIVE_PATH_LIMIT_ENTRIES_RELOCATED") {
			// The concise reason describes the relocation; full original and
			// destination names live in the canonical payload, not UI text.
			relocated = strings.Contains(f.PayloadFull, name) && strings.Contains(f.PayloadFull, " -> ")
		}
	}
	if !fake || !relocated {
		t.Fatalf("missing entry provenance: %+v", e.Findings)
	}
}
