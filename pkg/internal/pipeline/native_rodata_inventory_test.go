package pipeline

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/evidencegraph"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestELFProxyMarkersRequireLocalCorroboration(t *testing.T) {
	file := &types.FileAnalysis{Path: "lib/arm64-v8a/libfixture.so"}
	inventory := newELFStringInventory(file)
	inventory.scan([]byte("TCPProxy\000WebSocket heartbeat timeout\000not ProxyReactor\000"), 0x100, ".rodata")
	inventory.emitCapabilities()
	if len(file.Matches) != 0 {
		t.Fatalf("generic or embedded words created an observation: %+v", file.Matches)
	}
	inventory.scan([]byte("ProxyReactor\000Proxy send queue full (diagnostic)\000"), 0x200, ".rodata")
	inventory.emitCapabilities()
	if len(file.Matches) != 1 {
		t.Fatalf("expected exactly one observation for the corroborated markers, got %d", len(file.Matches))
	}
	match := file.Matches[0]
	if match.Metadata["rule_id"] != nativeProxyRule || match.Severity != types.SeverityInfo ||
		len(match.Evidence) != 4 || !strings.Contains(match.Evidence[0].Description, "0x200") {
		t.Fatalf("wrong observation or marker offset: %+v", match)
	}
}

func TestELFPublicDERRequiresParsingAndReportsMetadata(t *testing.T) {
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(der)
	bad := base64.StdEncoding.EncodeToString(append([]byte{0x30}, bytes.Repeat([]byte("A"), 47)...))
	data := []byte(bad + "\000" + encoded + "\000" + encoded + "\000")
	file := &types.FileAnalysis{Path: "lib/arm64-v8a/libfixture.so"}
	inventory := newELFStringInventory(file)
	inventory.scan(data, 0x100, ".rodata")
	if len(file.Matches) != 1 || len(file.Matches[0].Evidence) != 1 {
		t.Fatalf("invalid or duplicate ASN.1 was accepted: %d matches", len(file.Matches))
	}
	match := file.Matches[0]
	if match.Metadata["rule_id"] != nativePublicKeyRule || strings.Contains(match.Evidence[0].Snippet, encoded) ||
		!strings.Contains(match.Evidence[0].Snippet, "Ed25519 public key") {
		t.Fatalf("unexpected public-key metadata: %+v", match.Evidence[0])
	}
}

func TestInstallReviewLinksIndependentFindingsAndRequiresCommonELF(t *testing.T) {
	result := types.NewAnalysisResult("")
	result.AppPackage = "com.example.app"
	makeFinding := func(rule, file, text string) finding.Finding {
		return finding.FromLegacy(finding.LegacyInput{RuleID: rule, Kind: finding.KindInventory,
			Title: text, Evidence: text, Location: finding.Location{File: file}})
	}
	signing := makeFinding("android.signing.google_namespace_public_aosp", "APK Signing Block", "Verified signing context")
	signing.Kind, signing.Severity = finding.KindMalware, "high"
	installer := makeFinding(nativeInstallerRule, "lib/arm64-v8a/libfixture.so", "Installer references")
	key := makeFinding(nativePublicKeyRule, "lib/arm64-v8a/other.so", "DSA public key")
	input := []finding.Finding{signing, installer, key}
	if profiles := correlateAPKStaticProfiles(result, input); len(profiles) != 0 {
		t.Fatal("distinct ELF members must not create a combined installation review")
	}
	input[2] = makeFinding(nativePublicKeyRule, "lib/arm64-v8a/libfixture.so", "DSA public key")
	profiles := correlateAPKStaticProfiles(result, input)
	if len(profiles) != 1 || profiles[0].Kind != finding.KindInventory || profiles[0].Severity != "info" ||
		len(profiles[0].SupportingFindings) != 3 {
		t.Fatalf("unexpected installation review: %+v", profiles)
	}
	result.Findings = append(input, profiles...)
	var edges int
	for _, edge := range evidencegraph.Build(result).Edges {
		if edge.Relation == "co_observed_with" {
			edges++
		}
	}
	if edges != 3 {
		t.Fatalf("expected one graph relation per supporting finding, got %d", edges)
	}
}
