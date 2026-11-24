package certaudit

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// writeTestAPK writes a zip with the given entries into a temp dir and returns
// its path. Only the META-INF entries matter to AnalyzeAPK.
func writeTestAPK(t *testing.T, entries map[string][]byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		f, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := f.Write(body); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	path := filepath.Join(t.TempDir(), "test.apk")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write apk: %v", err)
	}
	return path
}

// TestAnalyzeAPK_RealV1PKCS7Certificate uses a real v1 signature block taken
// from an Android debug-signed APK. Its certificate is 863 bytes long, which
// the old fixed-step heuristic could never match.
func TestAnalyzeAPK_RealV1PKCS7Certificate(t *testing.T) {
	sig, err := os.ReadFile(filepath.Join("testdata", "androiddebug.rsa"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	apk := writeTestAPK(t, map[string][]byte{
		"META-INF/MANIFEST.MF":  []byte("Manifest-Version: 1.0\n"),
		"META-INF/ANDROIDD.RSA": sig,
	})

	rep, err := AnalyzeAPK(apk)
	if err != nil {
		t.Fatalf("AnalyzeAPK: %v", err)
	}
	if !rep.V1Signed {
		t.Fatal("expected V1Signed")
	}
	if len(rep.Certs) != 1 {
		t.Fatalf("expected 1 certificate from PKCS#7 block, got %d", len(rep.Certs))
	}
	if !rep.Certs[0].IsDebug {
		t.Errorf("expected debug certificate, subject=%q", rep.Certs[0].Subject)
	}
	if rep.Verdict == "secure" {
		t.Errorf("debug-signed APK must not be graded secure, score=%d", rep.Score)
	}
}

// TestAnalyzeAPK_UnparseableSignatureEntry checks that a corrupt signature
// entry yields no certificates without failing the whole audit.
func TestAnalyzeAPK_UnparseableSignatureEntry(t *testing.T) {
	apk := writeTestAPK(t, map[string][]byte{
		"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\n"),
		"META-INF/CERT.RSA":    []byte{0x30, 0x82, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef},
	})

	rep, err := AnalyzeAPK(apk)
	if err != nil {
		t.Fatalf("AnalyzeAPK: %v", err)
	}
	if !rep.V1Signed {
		t.Error("expected V1Signed from the entry name")
	}
	if len(rep.Certs) != 0 {
		t.Errorf("expected no certificates from garbage input, got %d", len(rep.Certs))
	}
}

func TestDedupeCertsKeepsFirstOccurrence(t *testing.T) {
	in := []CertInfo{
		{SHA256: "aa", Subject: "v1"},
		{SHA256: "bb", Subject: "other"},
		{SHA256: "aa", Subject: "v2"},
	}
	out := dedupeCerts(in)
	if len(out) != 2 {
		t.Fatalf("expected 2 unique certificates, got %d", len(out))
	}
	if out[0].Subject != "v1" || out[1].Subject != "other" {
		t.Errorf("unexpected order or survivors: %+v", out)
	}
}
