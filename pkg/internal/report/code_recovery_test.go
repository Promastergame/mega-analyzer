package report

import (
	"bytes"
	"encoding/json"
	"html"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestMetadataRecoveryReasonsDistinguishOuterAndInnerLayers(t *testing.T) {
	for _, tc := range []struct{ reason, want string }{
		{"decoded JSON still contains 3 ENC: values; inner encryption remains unresolved and no endpoint is inferred", "outer JSON was recovered and scanned"},
		{"recognized encrypted envelope; metadata XOR did not recover a complete JSON object or array", "did not produce valid JSON"},
		{"recognized encrypted envelope has no configuration mapping; content remains unresolved", "no metadata mapping"},
	} {
		if got := codeRecoveryReason(tc.reason); !strings.Contains(got, tc.want) {
			t.Fatalf("reason %q rendered as %q", tc.reason, got)
		}
	}
}

func TestStaticAssetReportsRetainCompleteProofAndFilenameSelectionLimit(t *testing.T) {
	proof := "AssetManager.open/read argument -> Lasset/Codec;->xor([BLjava/lang/String;)[B; " + strings.Repeat("bounded pure calculation; ", 15) + "actual StringBuilder expression \"\" + unresolved runtime string + \".bt\"; runtime filename selection unverified"
	summary := &types.CodeRecoverySummary{Status: "analyzed", Artifacts: []types.RecoveredArtifact{{Kind: "html", SHA256: strings.Repeat("a", 64), SourceProofKind: "static_asset_decryption", Metadata: map[string]string{"source_path": "assets/1.bt", "algorithm": proof, "selection_limit": "runtime filename selection is unverified"}}}}
	for _, lang := range []Language{"en", "ru"} {
		opts := DefaultOptions()
		opts.Language = lang
		var htmlOutput strings.Builder
		NewHTMLReporter(nil).WithMarkdownOptions(opts).buildCodeRecovery(&htmlOutput, summary, nil)
		markdown := NewMarkdownRenderer(opts).Render(ReportView{CodeRecovery: summary})
		limit := codeRecoverySelectionLimit(lang, summary.Artifacts[0])
		for format, output := range map[string]string{"HTML": htmlOutput.String(), "Markdown": markdown} {
			if !strings.Contains(html.UnescapeString(output), proof) || !strings.Contains(output, limit) {
				t.Errorf("%s %s lost complete proof or visible runtime limitation: %s", lang, format, output)
			}
		}
	}
}

func TestCodeRecoveryUnknownAcrossReports(t *testing.T) {
	result := types.NewAnalysisResult("shell.apk")
	result.CodeRecovery = &types.CodeRecoverySummary{Status: "incomplete", UnresolvedSources: 1, Budgeted: 1,
		Issues: []types.CodeRecoveryIssue{{Source: "classes.dex", Reason: "embedded class budget exceeded"}}}
	// A legacy SAFE profile must not conceal subsequently reported blind spots.
	result.RiskProfile = map[string]interface{}{"overall_score": 0, "overall_level": "SAFE"}
	result.Run = &types.RunMetadata{Status: "incomplete", StopReason: "coverage_limits_or_errors"}
	for format, output := range map[string]string{
		"Markdown": NewMarkdownReporter(result).BuildMarkdown(),
		"HTML":     russianReporter(result).BuildHTML(),
	} {
		requiredText := []string{"UNKNOWN", "Embedded Code Recovery", "some embedded code remains unresolved", "resource limit"}
		if format == "HTML" {
			requiredText = []string{"Предварительная оценка", "Восстановленный код", "Часть вложенного кода осталась непроверенной", "лимит ресурсов"}
		}
		for _, required := range requiredText {
			if !strings.Contains(output, required) {
				t.Errorf("%s omitted %q", format, required)
			}
		}
		for _, forbidden := range []string{"SAFE", "coverage_limits_or_errors", "CLEAN"} {
			if strings.Contains(output, forbidden) {
				t.Errorf("%s contains misleading/internal status %q", format, forbidden)
			}
		}
	}
	result.RiskProfile, _ = rating.ResultProfile(result)
	var output bytes.Buffer
	if err := NewJSONReporter(result).GenerateStream(&output); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		RiskProfile  rating.RiskProfile         `json:"risk_profile"`
		CodeRecovery *types.CodeRecoverySummary `json:"code_recovery"`
	}
	if err := json.Unmarshal(output.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.RiskProfile.OverallLevel != "UNKNOWN" || !decoded.RiskProfile.Inconclusive || decoded.CodeRecovery.UnresolvedSources != 1 {
		t.Fatalf("JSON lost unresolved-code verdict: %+v", decoded)
	}
}

func TestRecoveredFileReportAttributesFindingsAndLoader(t *testing.T) {
	result := types.NewAnalysisResult("app.apk")
	sha := strings.Repeat("a", 64)
	path := "recovered_code/" + sha + ".dex#code/Fixture.smali"
	result.CodeRecovery = &types.CodeRecoverySummary{
		Status: "analyzed", DEXPayloads: 1, RecoveredClasses: 1, RecoveredMethods: 2,
		Artifacts: []types.RecoveredArtifact{{Kind: "dex", SHA256: sha,
			DEXAnalysis: &types.RecoveredDEXAnalysis{TotalClasses: 1, AnalyzedClasses: 1, AnalyzedMethods: 2}}},
	}
	result.Findings = []finding.Finding{
		{Kind: finding.KindInventory, Title: "Inner finding", Locations: []finding.Location{{File: path, Line: 4}}},
		{Kind: finding.KindMalware, Title: "Host loader", RuleID: finding.RuleMediaLoaderTarget, Locations: []finding.Location{{File: "smali/Host.smali", Line: 10}},
			Evidence: []finding.Evidence{{Type: "recovered_class", Location: finding.Location{File: path}}}},
		{Kind: finding.KindInventory, Title: "Unrelated finding", Locations: []finding.Location{{File: "smali/Other.smali"}, {File: path}}},
	}
	for _, lang := range []Language{"en", "ru"} {
		opts := DefaultOptions()
		opts.Language = lang
		var htmlOutput strings.Builder
		NewHTMLReporter(result).WithMarkdownOptions(opts).buildCodeRecovery(&htmlOutput, result.CodeRecovery, NewViewBuilder(result, opts).Build().TypedFindings)
		for _, expected := range []string{
			lang.pick("Classes analyzed: 1 of 1. Methods analyzed: 2.", "Проанализировано классов: 1 из 1. Методов: 2."),
			lang.pick("Findings in the recovered file", "Находки в восстановленном файле"), "Inner finding", "Fixture.smali:4",
			lang.pick("Loading by the host app", "Загрузка из приложения"), "Host loader", "Host.smali:10",
		} {
			if !strings.Contains(htmlOutput.String(), expected) {
				t.Errorf("%s recovered file details missing %q", lang, expected)
			}
		}
		if strings.Contains(htmlOutput.String(), "Unrelated finding") {
			t.Fatal("finding from the host app was attributed to the recovered file")
		}
	}
}

func TestCodeRecoveryProvenanceEscapesUntrustedText(t *testing.T) {
	summary := &types.CodeRecoverySummary{Status: "analyzed", NativePayloads: 1, Artifacts: []types.RecoveredArtifact{{Kind: "elf", Size: 64, SHA256: strings.Repeat("a", 64),
		Metadata: map[string]string{"source_path": `C:\private\extract\native.so`, "local_path": `C:\private\recovered.so`, "algorithm": "<script>alert(1)</script>|`x`\nsecond line"}}}}
	var htmlOutput strings.Builder
	NewHTMLReporter(nil).buildCodeRecovery(&htmlOutput, summary, nil)
	md := NewMarkdownRenderer(DefaultOptions()).Render(ReportView{CodeRecovery: summary})
	for format, output := range map[string]string{"HTML": htmlOutput.String(), "Markdown": md} {
		if !strings.Contains(output, "native.so") || !strings.Contains(output, strings.Repeat("a", 64)) {
			t.Errorf("%s lost relative provenance/hash", format)
		}
		for _, forbidden := range []string{"<script>", "private", "extract", "recovered.so"} {
			if strings.Contains(output, forbidden) {
				t.Errorf("%s exposed %q", format, forbidden)
			}
		}
	}
}
