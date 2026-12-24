package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/certaudit"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/testutil"
	"mega-analyzer/pkg/internal/types"
)

func TestSplitBaseCertificateAuditAndIntelligence(t *testing.T) {
	root := testutil.TempDir(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const manifest = `<manifest package="com.example.splitfixture"><application/></manifest>`
	base, baseSHA := signedSplitFixture(t, root, key, 1, map[string][]byte{"AndroidManifest.xml": []byte(manifest)})
	config, configSHA := signedSplitFixture(t, root, key, 2, map[string][]byte{
		"AndroidManifest.xml": []byte(`<manifest package="com.example.splitfixture" split="config.en"/>`),
	})
	outer, outerSHA := signedSplitFixture(t, root, key, 3, map[string][]byte{"AndroidManifest.xml": []byte(manifest), "assets/base.apk": base})
	for _, tc := range []struct {
		name, baseMember, configMember string
		wantSHA, unwantedSHA           string
	}{
		{"app.xapk", "base.apk", "config.en.apk", baseSHA, configSHA},
		// base-en sorts first, but it cannot supply the base signing identity.
		{"app.apks", "splits/base-master.apk", "splits/base-en.apk", baseSHA, configSHA},
		{"carrier.apk", "", "", outerSHA, baseSHA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := filepath.Join(root, tc.name)
			data := outer
			if tc.baseMember != "" {
				data = splitFixtureZIP(t, map[string][]byte{tc.baseMember: base, tc.configMember: config})
			}
			if err := os.WriteFile(input, data, 0600); err != nil {
				t.Fatal(err)
			}
			app := NewApp()
			app.opts = &CLIOptions{Target: input, EnableCertAudit: true, NoHTML: true}
			app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
			app.extractor = apkloader.NewExtractor()
			app.extractor.TempDir = root
			ctx := context.Background()
			decoded, err := app.extractAPKorDEX(ctx, nil, input)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(app.cleanup)
			out := testutil.TempDir(t)
			result := types.NewAnalysisResult(decoded)
			result.AppPackage = "com.example.splitfixture"
			app.runMediumModules(result, decoded, out, app.originalAPKPath)
			if err := app.generateReports(ctx, result, out); err != nil {
				t.Fatal(err)
			}

			var audit certaudit.Report
			readSplitReport(t, filepath.Join(out, "medium", "cert_audit.json"), &audit)
			if audit.Target != tc.name || audit.APKSource != tc.baseMember || audit.SignatureStatus != "valid" || len(audit.Certs) != 1 || audit.Certs[0].SHA256 != tc.wantSHA {
				t.Fatalf("audit did not inspect the intended APK: %+v", audit)
			}
			if signing := result.Run.APKSigning; signing == nil || signing.Source != tc.baseMember || len(signing.Certificates) != 1 || !signing.Certificates[0].Verified || signing.Certificates[0].SHA256 != tc.wantSHA {
				t.Fatalf("run signing does not describe the intended APK: %+v", signing)
			}
			var intel report.StaticIntelligenceView
			readSplitReport(t, filepath.Join(out, "IOC.json"), &intel)
			source := "APK signing certificate"
			if tc.baseMember != "" {
				source = tc.baseMember + "!/" + source
			}
			found := false
			for _, ioc := range intel.IOCs {
				if ioc.Type == "certificate-sha256" {
					found = true
					if ioc.Value != tc.wantSHA || ioc.Stage != "outer" || ioc.Source != source {
						t.Fatalf("misattributed signer IOC: %+v", ioc)
					}
				}
			}
			if !found {
				t.Fatal("signer IOC missing")
			}
			var fp report.CampaignFingerprint
			readSplitReport(t, filepath.Join(out, "FINGERPRINT.json"), &fp)
			if fp.ArtifactSHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) || !slices.Contains(fp.Features, "certificate:"+tc.wantSHA) || slices.Contains(fp.Features, "certificate:"+tc.unwantedSHA) {
				t.Fatalf("artifact and signer fingerprints lost or conflated: %+v", fp)
			}
		})
	}
}

func signedSplitFixture(t *testing.T, dir string, key *rsa.PrivateKey, serial int64, entries map[string][]byte) ([]byte, string) {
	t.Helper()
	p := filepath.Join(dir, fmt.Sprintf("member-%d.apk", serial))
	if err := os.WriteFile(p, splitFixtureZIP(t, entries), 0600); err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Split Test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := apkloader.SignV2V3(p, key, cert, 28); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return data, fmt.Sprintf("%x", sha256.Sum256(der))
}

func splitFixtureZIP(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, data := range entries {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func readSplitReport(t *testing.T, path string, dst any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, dst); err != nil {
		t.Fatal(err)
	}
}
