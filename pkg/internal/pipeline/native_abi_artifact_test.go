package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestNativeArtifactEvidenceKeepsMeasurementABI(t *testing.T) {
	first, second := "lib/arm64-v8a/a.so", "lib/x86/a.so"
	artifact := types.ArtifactFinding{Path: first, Paths: []string{first, second}, ABIs: []string{"arm64-v8a", "x86"},
		Reason: "Entropy measurements", Payload: "entropy 7.6\nentropy 7.8", Stages: []string{"native-id: entropy-elevated", "native-assessment: inventory"},
		Evidence: []finding.Evidence{
			finding.NewEvidence("sidecar", "Entropy", "entropy 7.6", finding.Location{File: first, Line: 1}),
			finding.NewEvidence("sidecar", "Entropy", "entropy 7.8", finding.Location{File: second, Line: 1}),
		},
	}
	item := typedFindingFromArtifact(artifact)
	if len(item.Evidence) != 2 || item.Evidence[0].Snippet != "entropy 7.6" || item.Evidence[0].Location.File != first || item.Evidence[1].Snippet != "entropy 7.8" || item.Evidence[1].Location.File != second {
		t.Fatalf("measurements assigned to wrong ABI: %+v", item)
	}
}

func TestContextArtifactsKeepHeaderSeparateFromABIStringOffsets(t *testing.T) {
	var items []finding.Finding
	for _, abi := range []string{"arm64-v8a", "armeabi-v7a"} {
		file := "lib/" + abi + "/a.so"
		artifact := types.ArtifactFinding{Path: file, Title: "Native contextual references: proxy tunnel", Description: "Static context only.",
			Reason: "Native contextual references: proxy tunnel: Static context only.", Stages: []string{"native-id: proxy_tunnel", "native-assessment: inventory"},
			Evidence: []finding.Evidence{finding.NewEvidence("native_context_string", abi+" offset", "vless", finding.Location{File: file})}}
		items = append(items, typedFindingFromArtifact(artifact))
	}
	got := finding.GroupNativeABI(items)
	if len(got) != 1 || got[0].Title != "Native contextual references: proxy tunnel" || got[0].Description != "Static context only." || len(got[0].Evidence) != 2 {
		t.Fatalf("ABI merge mixed descriptions/offsets: %+v", got)
	}
}

func TestAPKIDNativeArtifactsKeepStableRuleAndBothABILocations(t *testing.T) {
	artifact := types.ArtifactFinding{Path: "lib/arm64-v8a/a.so", Paths: []string{"lib/arm64-v8a/a.so", "lib/armeabi-v7a/a.so"},
		Stages: []string{"module: apkid", "apkid-id: anti_vm.qemu", "inventory", "target: lib/arm64-v8a/a.so"}, Reason: "APKiD QEMU"}
	got := finding.GroupNativeABI([]finding.Finding{typedFindingFromArtifact(artifact)})
	if len(got) != 1 || got[0].RuleID != "apkid.anti_vm.qemu" || len(got[0].ABIs) != 2 || !strings.Contains(finding.NativeLibraryLabel(got[0]), "a.so") {
		t.Fatalf("APKiD lost native identity: %+v", got)
	}
}

func TestDefaultSMSRoleSidecarKeepsCanonicalIDAndDisabledState(t *testing.T) {
	artifact := types.ArtifactFinding{Path: "mobsf/MANIFEST_AUDIT.md", Reason: "[manifest.default_sms_app_role] Declared SMS role",
		Title: "Declared SMS role", Description: "Components are disabled; current eligibility is not established.",
		Stages: []string{"module: manifest_audit", "target: AndroidManifest.xml"}}
	item := typedFindingFromArtifact(artifact)
	if item.RuleID != "manifest.default_sms_app_role" || item.Title != artifact.Title || item.Description != artifact.Description || item.Kind != finding.KindInventory || item.Locations[0].File != "AndroidManifest.xml" {
		t.Fatalf("fallback sidecar loses SMS contract identity/state: %+v", item)
	}
}
