package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestNativeABICardsShowOneCopyOfEvidence(t *testing.T) {
	result := types.NewAnalysisResult("app")
	for _, abi := range []string{"arm64-v8a", "armeabi-v7a", "x86", "x86_64"} {
		result.Findings = append(result.Findings, finding.FromLegacy(finding.LegacyInput{
			RuleID: "native.import-connect", Kind: finding.KindInventory, Title: "Socket import", Description: "Network API import",
			EvidenceType: "native", Evidence: "connect()", Location: finding.Location{File: "lib/" + abi + "/transport.so"},
		}))
	}
	views := NewViewBuilder(result, MarkdownOptions{}).buildTypedFindings()
	if len(views) != 1 || len(views[0].EvidenceItems) != 1 || len(views[0].Locations) != 4 {
		t.Fatalf("duplicate native cards: %+v", views)
	}
	if views[0].File != "transport.so (arm64-v8a, armeabi-v7a, x86, x86_64)" {
		t.Fatalf("missing ABI label: %+v", views[0])
	}
	var output strings.Builder
	(&HTMLReporter{}).buildFindingExplanationRows(&output, views, findingReviewIndex{})
	if strings.Count(output.String(), "connect()") != 1 {
		t.Fatalf("duplicate evidence text: %s", output.String())
	}
	if len(result.Findings[0].Evidence) != 1 || result.Findings[0].Evidence[0].Location.File != "lib/arm64-v8a/transport.so" {
		t.Fatal("render mutated source evidence")
	}
}

func TestNativeABIEvidenceGroupsEqualStringsAtDifferentOffsets(t *testing.T) {
	items := []finding.Evidence{
		finding.NewEvidence("native", ".dynstr offset 0x100", "Java_template_call", finding.Location{File: "lib/arm64-v8a/a.so"}),
		finding.NewEvidence("native", ".dynstr offset 0x280", "Java_template_call", finding.Location{File: "lib/x86/a.so"}),
	}
	got := nativeDisplayEvidence(items, "a.so (arm64-v8a, x86)")
	if len(got) != 1 || !strings.Contains(got[0].Description, "arm64-v8a: .dynstr offset 0x100") || !strings.Contains(got[0].Description, "x86: .dynstr offset 0x280") {
		t.Fatalf("lost source offsets or repeated text: %+v", got)
	}
}

func TestNativeContextABICardUsesPrimaryOffsetAndFullStringIdentity(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	for _, row := range []struct{ abi, offset string }{{"armeabi-v7a", "0x5205"}, {"arm64-v8a", "0x4ab3"}} {
		item := finding.FromLegacy(finding.LegacyInput{RuleID: "native.proxy_tunnel", Kind: finding.KindInventory,
			Title: "Native contextual references: proxy tunnel", Description: "Static context does not establish C2.",
			Location: finding.Location{File: "lib/" + row.abi + "/transport.so"}})
		item.Evidence = []finding.Evidence{finding.NewEvidence("native_context_string", ".rodata file offset "+row.offset, `src\vless.rs`, item.Locations[0])}
		result.Findings = append(result.Findings, item)
	}
	views := NewViewBuilder(result, MarkdownOptions{}).buildTypedFindings()
	if len(views) != 1 || len(views[0].EvidenceItems) != 1 || strings.Contains(views[0].Description, "\n") {
		t.Fatalf("repeated contextual description: %+v", views)
	}
	if desc := views[0].EvidenceItems[0].Description; !strings.Contains(desc, "arm64-v8a") || !strings.Contains(desc, "0x4ab3") || strings.Contains(desc, "0x5205") {
		t.Fatalf("display did not select primary offset: %s", desc)
	}
	if result.Findings[0].Evidence[0].Description != ".rodata file offset 0x5205" {
		t.Fatal("raw ABI evidence was changed")
	}
}

func TestNativeContextPreviewRetainsRawJSON(t *testing.T) {
	evidence := finding.NewEvidence("native_context_string", "Rust adjacent literals", strings.Repeat("adjacent", 40)+"x25519", finding.Location{File: "lib/arm64-v8a/a.so"})
	evidence.Preview = `file_offset=0x100; preview="no x25519 key_share"`
	got := nativeDisplayEvidence([]finding.Evidence{evidence}, "a.so (arm64-v8a)")
	if len(got) != 1 || got[0].Snippet != evidence.Preview || !strings.Contains(evidence.Snippet, strings.Repeat("adjacent", 40)) {
		t.Fatal("bounded display changed raw evidence")
	}
	// A recovered/standalone ELF has no archive ABI label to trigger merging.
	evidence.Location.File = "assets/recovered.elf"
	item := finding.FromLegacy(finding.LegacyInput{RuleID: "native.key_exchange_reference", Kind: finding.KindInventory, Location: evidence.Location})
	item.Evidence = []finding.Evidence{evidence}
	result := types.NewAnalysisResult("fixture")
	result.Findings = []finding.Finding{item}
	views := NewViewBuilder(result, MarkdownOptions{}).buildTypedFindings()
	if len(views) != 1 || views[0].Evidence != evidence.Preview || views[0].EvidenceItems[0].Snippet != evidence.Preview {
		t.Fatalf("recovered ELF still displays raw concatenation: %+v", views)
	}
}

func TestAPKIDNativeFindingsMergeOnlySameSignatureAndLibrary(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	for _, abi := range []string{"arm64-v8a", "armeabi-v7a"} {
		for _, rule := range []string{"apkid.anti_debug.frida", "apkid.anti_debug.ptrace"} {
			result.Findings = append(result.Findings, finding.FromLegacy(finding.LegacyInput{RuleID: rule, Kind: finding.KindMalware,
				Title: rule, Location: finding.Location{File: "lib/" + abi + "/a.so"}, Evidence: rule}))
		}
	}
	views := NewViewBuilder(result, MarkdownOptions{}).buildTypedFindings()
	if len(views) != 2 || len(views[0].ABIs) != 2 || len(views[1].ABIs) != 2 {
		t.Fatalf("APKiD variants/independent signatures mishandled: %+v", views)
	}
}

func TestNativeABIMachineCodeFallbackGroupsVariants(t *testing.T) {
	result := types.NewAnalysisResult("app")
	for _, abi := range []string{"arm64-v8a", "x86"} {
		result.MachineCodeReports = append(result.MachineCodeReports, types.MachineCodeReport{Target: "lib/" + abi + "/transport.so",
			Findings: []types.MachineCodeFinding{{Category: "remote-control", Title: "Native controller", Severity: "high", Evidence: "command dispatcher"}},
		})
	}
	views := NewViewBuilder(result, MarkdownOptions{}).buildTypedFindings()
	if len(views) != 1 || len(views[0].ABIs) != 2 {
		t.Fatalf("fallback duplicates: %+v", views)
	}
}

func TestNativeABIMachineCodeKeepsDistinctRulesInOneCategory(t *testing.T) {
	result := types.NewAnalysisResult("app")
	for _, abi := range []string{"arm64-v8a", "x86"} {
		result.MachineCodeReports = append(result.MachineCodeReports, types.MachineCodeReport{Target: "lib/" + abi + "/transport.so",
			Findings: []types.MachineCodeFinding{
				{RuleID: "native.import-system", Category: "import", Title: "system()", Severity: "high", Evidence: "system"},
				{RuleID: "native.import-execve", Category: "import", Title: "execve()", Severity: "high", Evidence: "execve"},
			},
		})
	}
	for _, legacy := range []bool{false, true} {
		if legacy {
			for i := range result.MachineCodeReports {
				for j := range result.MachineCodeReports[i].Findings {
					result.MachineCodeReports[i].Findings[j].RuleID = ""
				}
			}
		}
		views := NewViewBuilder(result, MarkdownOptions{}).buildTypedFindings()
		if len(views) != 2 || len(views[0].ABIs) != 2 || len(views[1].ABIs) != 2 {
			t.Fatalf("distinct rules merged (legacy=%v): %+v", legacy, views)
		}
	}
}
