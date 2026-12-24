package apkloader

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/pkcs12"
	"mega-analyzer/pkg/internal/testutil"
)

func TestNativePKCS12SigningUsesSelectedIdentity(t *testing.T) {
	previous := Standalone()
	SetStandalone(true)
	t.Cleanup(func() { SetStandalone(previous) })
	key, cert, err := generateDebugCertificate()
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(cert.Raw)
	dir := testutil.TempDir(t)
	for _, identityType := range []string{"generated", "legacy"} {
		var data []byte
		if identityType == "generated" {
			data, err = pkcs12.Encode(key, cert, "selected-password")
		} else {
			data, err = os.ReadFile("testdata/pkcs12/legacy-3des.der")
		}
		if err != nil {
			t.Fatal(err)
		}
		password := "selected-password"
		if identityType == "legacy" {
			password = "fixture-password"
		}
		_, selectedCert, _, err := pkcs12.DecodeChain(data, password)
		if err != nil {
			t.Fatal(err)
		}
		expectedFingerprint := sha256.Sum256(selectedCert.Raw)
		if identityType == "generated" && expectedFingerprint != want {
			t.Fatal("generated archive changed the selected certificate")
		}
		path := filepath.Join(dir, "identity.p12")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		apk := filepath.Join(dir, "app.apk")
		writeTinyAPK(t, apk)
		result, err := SignAPKWithConfig(apk, SignConfig{PKCS12Path: path, StorePass: password})
		if err != nil {
			t.Fatal(err)
		}
		if result.DebugKey || result.Method != SignMethodPKCS12 || result.SignerSHA256 != hex.EncodeToString(expectedFingerprint[:]) {
			t.Fatalf("wrong signing identity: %+v", result)
		}
		v1, err := VerifyV1SignatureOffline(apk)
		if err != nil || v1 != result.SignerSHA256 {
			t.Fatalf("v1 signature: %s %v", v1, err)
		}
		v23, err := VerifyV2V3Offline(apk)
		if err != nil || !v23.V2 || !v23.V3 || v23.SignerSHA256 != v1 {
			t.Fatalf("v2/v3 signature: %+v %v", v23, err)
		}
		before, _ := os.ReadFile(apk)
		if _, err := SignAPKWithConfig(apk, SignConfig{PKCS12Path: path, StorePass: "incorrect-secret"}); err == nil || strings.Contains(err.Error(), "incorrect-secret") {
			t.Fatalf("wrong password did not fail safely: %v", err)
		}
		after, _ := os.ReadFile(apk)
		if !bytes.Equal(before, after) {
			t.Fatal("incorrect password modified the APK")
		}
	}
}

func TestNativePKCS12RejectsUnsupportedIdentity(t *testing.T) {
	dir := testutil.TempDir(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, template, err := generateDebugCertificate()
	if err != nil {
		t.Fatal(err)
	}
	template.SignatureAlgorithm = x509.ECDSAWithSHA256
	template.PublicKey = &key.PublicKey
	template.PublicKeyAlgorithm = x509.ECDSA
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	data, err := pkcs12.Encode(key, cert, "password")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "unsupported.p12")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := SignAPKWithConfig("not-read.apk", SignConfig{PKCS12Path: path, StorePass: "password"}); err == nil || !strings.Contains(err.Error(), "RSA") {
		t.Fatalf("unsupported key not rejected clearly: %v", err)
	}
}

func TestPKCS12ExternalFixtures(t *testing.T) {
	for _, file := range []string{"modern.der", "legacy-3des.der", "legacy-rc2.der", "pbmac1.der", "java17.der"} {
		t.Run(file, func(t *testing.T) {
			const password = "fixture-password"
			data, err := os.ReadFile(filepath.Join("testdata", "pkcs12", file))
			if err != nil {
				t.Fatal(err)
			}
			_, cert, chain, err := pkcs12.DecodeChain(data, password)
			if err != nil {
				t.Fatal(err)
			}
			wantName := "Mega Analyzer Interoperability Test"
			if file == "java17.der" {
				wantName = "Java Interop"
			}
			if cert.Subject.CommonName != wantName || len(chain) != 0 {
				t.Fatalf("unexpected certificate or chain: %s, %d", cert.Subject.CommonName, len(chain))
			}
			if _, _, _, err := pkcs12.DecodeChain(data, "wrong-password"); err == nil {
				t.Fatal("wrong password accepted")
			}
			data[len(data)/2] ^= 1
			if _, _, _, err := pkcs12.DecodeChain(data, password); err == nil {
				t.Fatal("modified archive accepted")
			}
		})
	}
}

func TestNativePKCS12SignerChangeRequiresExplicitOptIn(t *testing.T) {
	previous := Standalone()
	SetStandalone(true)
	t.Cleanup(func() { SetStandalone(previous) })
	dir := testutil.TempDir(t)
	original := filepath.Join(dir, "original.apk")
	writeTinyAPK(t, original)
	if _, err := SignAPKWithConfig(original, SignConfig{}); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "project")
	if err := os.MkdirAll(filepath.Join(source, "META-INF"), 0755); err != nil {
		t.Fatal(err)
	}
	z, err := zip.OpenReader(original)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range z.File {
		if !strings.HasPrefix(entry.Name, "META-INF/") || entry.FileInfo().IsDir() {
			continue
		}
		rc, _ := entry.Open()
		data, _ := io.ReadAll(rc)
		rc.Close()
		if err := os.WriteFile(filepath.Join(source, filepath.FromSlash(entry.Name)), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	z.Close()
	key, cert, err := generateDebugCertificate()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := pkcs12.Encode(key, cert, "password")
	if err != nil {
		t.Fatal(err)
	}
	p12 := filepath.Join(dir, "selected.p12")
	if err := os.WriteFile(p12, identity, 0600); err != nil {
		t.Fatal(err)
	}
	r := NewAPKRebuilderWithOptions(BuildOptions{SourceDir: source, SigningPKCS12: p12, SigningStorePass: "password"})
	apk := filepath.Join(dir, "changed.apk")
	writeTinyAPK(t, apk)
	if err := r.signAndVerify(apk); err == nil || !strings.Contains(err.Error(), "does not match original") {
		t.Fatalf("unacknowledged signer change accepted: %v", err)
	}
	r.AllowSignerChange = true
	writeTinyAPK(t, apk)
	if err := r.signAndVerify(apk); err != nil {
		t.Fatalf("explicit signer change rejected: %v", err)
	}
	fp := sha256.Sum256(cert.Raw)
	want := hex.EncodeToString(fp[:])
	verified, err := VerifyV1SignatureOffline(apk)
	if err != nil || verified != want {
		t.Fatalf("signer does not match selected identity: %s %v", verified, err)
	}
	found := false
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "APK_SIGNER_CHANGED_EXPLICITLY" {
			found = true
		}
	}
	if !found {
		t.Fatal("explicit signer change was not reported")
	}
}

func TestReleaseCompressionLevelSurvivesAlignmentAndSigning(t *testing.T) {
	previous := Standalone()
	SetStandalone(true)
	t.Cleanup(func() { SetStandalone(previous) })
	dir := testutil.TempDir(t)
	body := []byte(strings.Repeat("Mega Analyzer release compression. ", 16000))
	asset := filepath.Join(dir, "asset.txt")
	if err := os.WriteFile(asset, body, 0644); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(asset)
	sizes := map[int]uint64{}
	for _, level := range []int{0, 1, 9} {
		r := NewAPKRebuilderWithOptions(BuildOptions{CompressionLevel: &level})
		r.meta = &APKMeta{DoNotCompress: []string{"custom"}}
		compress := r.shouldCompressFile("assets/asset.txt")
		if compress != (level != 0) || r.shouldCompressFile("resources.arsc") {
			t.Fatalf("level %d did not compress an eligible asset or compressed resources.arsc", level)
		}
		path := filepath.Join(dir, "unsigned.apk")
		if err := r.createZipArchive(context.Background(), []FileEntry{{RelativePath: "assets/asset.txt", FullPath: asset, Info: info, ShouldCompress: compress}}, path); err != nil {
			t.Fatal(err)
		}
		aligned := filepath.Join(dir, "aligned.apk")
		if err := AlignAPK(path, aligned); err != nil {
			t.Fatal(err)
		}
		if _, err := SignAPKWithConfig(aligned, SignConfig{}); err != nil {
			t.Fatal(err)
		}
		archive, err := zip.OpenReader(aligned)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, entry := range archive.File {
			if entry.Name != "assets/asset.txt" {
				continue
			}
			found = true
			wantMethod := uint16(zip.Deflate)
			if level == 0 {
				wantMethod = zip.Store
			}
			if entry.Method != wantMethod {
				t.Fatalf("level %d method %d, want %d", level, entry.Method, wantMethod)
			}
			sizes[level] = entry.CompressedSize64
			rc, _ := entry.Open()
			got, err := io.ReadAll(rc)
			rc.Close()
			if err != nil || !bytes.Equal(got, body) {
				t.Fatal("release changed the asset bytes")
			}
		}
		archive.Close()
		if !found {
			t.Fatal("release lost the asset")
		}
	}
	if sizes[9] >= sizes[0]/10 || sizes[9] > sizes[1] {
		t.Fatalf("compression level was not honored: %v", sizes)
	}
}
