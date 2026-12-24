package pipeline

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestEmbeddedAPKExpansionExhaustionDoesNotReturnPartialSuccess(t *testing.T) {
	data := embeddedTestZIP(t, embeddedTestZIPEntry{name: "assets/later.dat", data: []byte("payload")})
	const manifest = `<manifest package="safe.test"/>`
	for _, expanded := range []int64{
		int64(len(embeddedTestDEX())), // The manifest must not bypass an exhausted budget.
		int64(len(embeddedTestDEX()) + len(manifest)), // A later asset must not disappear silently.
	} {
		content, err := readEmbeddedAPKBudget(data, 1<<20, expanded, 1024)
		if err == nil || !strings.Contains(err.Error(), "expansion budget") || content != nil {
			t.Fatalf("exhausted expansion cap returned a partial APK: cap=%d content=%+v err=%v", expanded, content, err)
		}
	}
}

func TestEmbeddedAPKRecoveredManifestUsesExpansionBudget(t *testing.T) {
	const manifest = `<manifest package="safe.test"/>`
	for _, tc := range []struct {
		name  string
		patch func([]byte)
	}{
		{"inflated size", func(header []byte) { binary.LittleEndian.PutUint32(header[24:], 0xfffffffe) }},
		{"unsupported method", func(header []byte) { binary.LittleEndian.PutUint16(header[10:], 99) }},
		{"bad checksum", func(header []byte) { header[16] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := embeddedTestZIP(t)
			patchEmbeddedManifestDirectory(t, data, tc.patch)
			exact := int64(len(embeddedTestDEX()) + len(manifest))
			if content, err := readEmbeddedAPKBudget(data, 1<<20, exact, 1024); err != nil || string(content.manifest) != manifest {
				t.Fatalf("bounded structural manifest recovery failed: content=%+v err=%v", content, err)
			}
			if content, err := readEmbeddedAPKBudget(data, 1<<20, exact-1, 1024); err == nil || !strings.Contains(err.Error(), "expansion budget") || content != nil {
				t.Fatalf("recovered manifest bypassed expansion cap: content=%+v err=%v", content, err)
			}
		})
	}
}

func patchEmbeddedManifestDirectory(t *testing.T, data []byte, patch func([]byte)) {
	t.Helper()
	for offset := 0; offset+46 <= len(data); {
		rel := bytes.Index(data[offset:], []byte("PK\x01\x02"))
		if rel < 0 {
			break
		}
		offset += rel
		header := data[offset:]
		nameLen := int(binary.LittleEndian.Uint16(header[28:]))
		if offset+46+nameLen > len(data) {
			t.Fatal("fixture central directory is truncated")
		}
		if string(header[46:46+nameLen]) == "AndroidManifest.xml" {
			patch(header)
			return
		}
		offset += 46 + nameLen
	}
	t.Fatal("fixture manifest central directory entry was not found")
}
