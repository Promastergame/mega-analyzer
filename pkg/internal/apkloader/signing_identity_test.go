package apkloader

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/pkcs12"
	"mega-analyzer/pkg/internal/testutil"
)

func TestGeneratedSigningIdentityIsEncryptedReusableAndSignsAPK(t *testing.T) {
	identity, err := GenerateSigningIdentity("  Personal signing key  ", "private-password", 2048)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, cert, chain, err := pkcs12.DecodeChain(identity.PKCS12, "private-password")
	if err != nil {
		t.Fatal(err)
	}
	key, ok := privateKey.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() != 2048 || key.Validate() != nil {
		t.Fatal("identity does not contain a valid 2048-bit RSA key")
	}
	if cert.Subject.CommonName != "Personal signing key" || len(chain) != 0 || cert.NotAfter.Before(time.Now().AddDate(24, 0, 0)) || cert.SerialNumber.Sign() != 1 {
		t.Fatal("unexpected signing certificate subject, validity or serial")
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		t.Fatalf("generated certificate signature is invalid: %v", err)
	}
	fingerprint := sha256.Sum256(cert.Raw)
	want := hex.EncodeToString(fingerprint[:])
	if identity.SHA256 != want {
		t.Fatal("identity fingerprint does not match the generated certificate")
	}
	if _, _, _, err := pkcs12.DecodeChain(identity.PKCS12, "wrong-password"); err == nil {
		t.Fatal("PKCS#12 accepted a wrong password")
	}
	dir := testutil.TempDir(t)
	keyPath := filepath.Join(dir, "personal.p12")
	if err := os.WriteFile(keyPath, identity.PKCS12, 0600); err != nil {
		t.Fatal(err)
	}
	previous := Standalone()
	SetStandalone(true)
	t.Cleanup(func() { SetStandalone(previous) })
	// The downloaded identity must retain the same signer across later builds.
	for _, filename := range []string{"first.apk", "second.apk"} {
		apkPath := filepath.Join(dir, filename)
		writeTinyAPK(t, apkPath)
		outcome, err := SignAPKWithConfig(apkPath, SignConfig{PKCS12Path: keyPath, StorePass: "private-password"})
		if err != nil || outcome.SignerSHA256 != want || outcome.DebugKey {
			t.Fatalf("generated identity not used for %s: %+v %v", filename, outcome, err)
		}
		v1, err := VerifyV1SignatureOffline(apkPath)
		if err != nil || v1 != want {
			t.Fatalf("v1 signature did not use the generated identity: %s %v", v1, err)
		}
		if info := InspectAPKSigning(apkPath); info == nil {
			t.Fatal("signing inspection returned nil for signed APK")
		} else {
			v1Verified := false
			for _, cert := range info.Certificates {
				if strings.EqualFold(cert.SHA256, want) && cert.Verified {
					v1Verified = true
				}
			}
			if !v1Verified {
				t.Fatalf("InspectAPKSigning did not mark the v1-verified signer: %+v", info.Certificates)
			}
		}
		v23, err := VerifyV2V3Offline(apkPath)
		if err != nil || !v23.V2 || !v23.V3 || v23.SignerSHA256 != want {
			t.Fatalf("v2/v3 signatures did not use the generated identity: %+v %v", v23, err)
		}
	}
}

func TestExtractSigningBlockCertificatesFromV2V3Block(t *testing.T) {
	identity, err := GenerateSigningIdentity("Block fallback", "block-password", 2048)
	if err != nil {
		t.Fatal(err)
	}
	dir := testutil.TempDir(t)
	keyPath := filepath.Join(dir, "block.p12")
	if err := os.WriteFile(keyPath, identity.PKCS12, 0600); err != nil {
		t.Fatal(err)
	}
	previous := Standalone()
	SetStandalone(true)
	t.Cleanup(func() { SetStandalone(previous) })
	apkPath := filepath.Join(dir, "block.apk")
	writeTinyAPK(t, apkPath)
	outcome, err := SignAPKWithConfig(apkPath, SignConfig{PKCS12Path: keyPath, StorePass: "block-password"})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	data, err := os.ReadFile(apkPath)
	if err != nil {
		t.Fatal(err)
	}
	certs := extractSigningBlockCertificates(bytes.NewReader(data), int64(len(data)))
	if len(certs) != 1 {
		t.Fatalf("expected 1 extracted signer cert, got %+v", certs)
	}
	if !strings.EqualFold(certs[0].SHA256, outcome.SignerSHA256) {
		t.Fatalf("extracted cert mismatch: got %s want %s", certs[0].SHA256, outcome.SignerSHA256)
	}
	if certs[0].Verified {
		t.Fatal("block-extracted cert must stay unverified")
	}
	hasV2 := false
	for _, s := range certs[0].Schemes {
		hasV2 = hasV2 || s == "v2"
	}
	if !hasV2 {
		t.Fatalf("expected v2 scheme, got %v", certs[0].Schemes)
	}
}

func TestGeneratedSigningIdentityAccepts3072BitRSA(t *testing.T) {
	identity, err := GenerateSigningIdentity("Личный ключ", "another-private-password", 3072)
	if err != nil {
		t.Fatal(err)
	}
	key, cert, _, err := pkcs12.DecodeChain(identity.PKCS12, "another-private-password")
	if err != nil || key.(*rsa.PrivateKey).N.BitLen() != 3072 || cert.Subject.CommonName != "Личный ключ" {
		t.Fatalf("incorrect 3072-bit identity: %v", err)
	}
}

func TestGenerateSigningIdentityRejectsInvalidOptionsWithoutEchoingSecrets(t *testing.T) {
	for _, tc := range []struct {
		name     string
		password string
		bits     int
	}{
		{"", "private-password", 2048},
		{"  ", "private-password", 2048},
		{strings.Repeat("Я", 81), "private-password", 2048},
		{"line\nname", "private-password", 2048},
		{"my key", "short", 2048},
		{"my key", strings.Repeat("secret", 180), 2048},
		{"my key", "private-password", 1024},
		{"my key", "private-password", 4096},
	} {
		identity, err := GenerateSigningIdentity(tc.name, tc.password, tc.bits)
		if err == nil || len(identity.PKCS12) != 0 || identity.SHA256 != "" || strings.Contains(err.Error(), tc.password) {
			t.Fatalf("invalid options must not produce an identity or leak a password: %v", err)
		}
	}
}
