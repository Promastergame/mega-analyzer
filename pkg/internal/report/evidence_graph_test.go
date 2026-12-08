package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/evidencegraph"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestEvidenceGraphHTMLIsEscapedAndLinked(t *testing.T) {
	result := types.NewAnalysisResult("app")
	result.EvidenceGraph = &types.EvidenceGraph{Version: "1", Nodes: []types.EvidenceNode{{ID: "node1", Kind: "file", Label: `<script>alert(1)</script>`, Path: `smali/<bad>.smali`}}}
	html := russianReporter(result).BuildHTML()
	if strings.Contains(html, `<script>alert(1)</script>`) {
		t.Fatal("evidence label was not escaped")
	}
	if !strings.Contains(html, "Связи и источники") || !strings.Contains(html, "evidence-node-list") {
		t.Fatal("evidence graph section missing")
	}
	if !strings.Contains(html, `id="evidence-graph"><details class="evidence-graph-disclosure"><summary>`) ||
		!strings.Contains(html, `</div></div></details><script type="application/json" id="evidence-graph-data">`) {
		t.Fatal("the evidence graph was not enclosed in one closed disclosure")
	}
}

func TestDeobfuscationMarkdownShowsBoundedEmulatorOutcome(t *testing.T) {
	result := types.NewAnalysisResult("app")
	result.Deobfuscation = &types.DeobfuscationResult{
		MethodsConsidered: 1, EmulatorAttempts: 1, EmulatorRecoveries: 1, RecoveredStrings: 1,
		Methods: []types.DeobfMethod{{
			ClassName: "Lx/D;", MethodName: "decrypt", CandidateScore: 3,
			Emulation:       &types.DeobfEmulation{Status: "recovered"},
			RecoveredValues: []types.DeobfRecoveredValue{{Value: "https://c2.example", Proof: "bounded execution"}},
		}},
	}
	md := NewMarkdownReporter(result).WithOptions(FullReportOptions()).BuildMarkdown()
	if !strings.Contains(md, "Bounded Dalvik emulator") || !strings.Contains(md, "recovered 1 value") || !strings.Contains(md, "https://c2.example") {
		t.Fatalf("emulator report missing:\n%s", md)
	}
}

func TestNilEvidenceGraphDoesNotRenderSection(t *testing.T) {
	html := NewHTMLReporter(types.NewAnalysisResult("app")).BuildHTML()
	if strings.Contains(html, `id="evidence-graph"`) {
		t.Fatal("nil evidence graph rendered")
	}
}

func TestEvidenceGraphShowsComponentEvidenceAsSupportingRecord(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.Findings = []finding.Finding{finding.FromLegacy(finding.LegacyInput{
		RuleID: "legacy.exported_component", Kind: finding.KindInventory, Title: "Exported component declaration",
		Severity: "info", EvidenceType: "manifest_component", Evidence: "fixture.Service",
		Location: finding.Location{File: "AndroidManifest.xml", Class: "fixture.Service", Line: 9},
	})}
	r.EvidenceGraph = evidencegraph.Build(r)
	output := russianReporter(r).BuildHTML()
	for _, expected := range []string{"Угроз и уязвимостей: 0", "Наблюдений: 1", "Записей с исходными данными: 1", "Объявлений компонентов: 1", "Исходные данные", "Относится к находке", `href="#evidence-`} {
		if !strings.Contains(output, expected) {
			t.Fatalf("graph lost role distinction or evidence ownership: %s", expected)
		}
	}
	if strings.Contains(output, "Causal provenance nodes") {
		t.Fatal("structural/model graph was described as proof of causal execution")
	}
}
