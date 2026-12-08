package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestReflectiveLoaderRequiresLinkedObjects(t *testing.T) {
	const fixture = `.class public Lapp/Reader;
.super Ljava/lang/Object;
.method public inspect(Ldalvik/system/DexClassLoader;)V
    new-instance v6, Ldalvik/system/DexClassLoader;
    invoke-direct {v6, v1, v2, v3, p0}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    const-string v5, "example.Reader"
    invoke-virtual {v6, v5}, Ldalvik/system/DexClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v0
    invoke-virtual {v0}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;
    move-result-object v1
    invoke-virtual {v0, v2, v3}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;
    move-result-object v2
    move-object v4, v1
    invoke-virtual {v2, v4, v3}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    return-void
.end method`
	for _, tc := range []struct {
		name, from, to string
		want           int
	}{
		{name: "literal class and linked method and instance", want: 40},
		{name: "instance from another class", from: "{v0}, Ljava/lang/Class;", to: "{v7}, Ljava/lang/Class;"},
		{name: "different method receiver", from: "{v2, v4, v3}", to: "{v8, v4, v3}"},
		{name: "instance overwritten", from: "move-object v4, v1", to: "const/4 v4, 0"},
		{name: "control flow joins", from: "move-object v4, v1", to: ":other_entry\n    move-object v4, v1"},
		{name: "unresolved class name", from: `const-string v5, "example.Reader"`, to: "move-object v5, p0"},
		{name: "ordinary class loader", from: "Ldalvik/system/DexClassLoader;", to: "Ljava/lang/ClassLoader;"},
		{name: "unrelated loader parameter", from: "{v6, v5}", to: "{p1, v5}"},
		{name: "loader register reassigned", from: "const-string v5", to: "move-object v6, p1\n    const-string v5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := fixture
			if tc.from != "" {
				source = strings.ReplaceAll(source, tc.from, tc.to)
			}
			class := parseCryptoFixture(t, source)
			r := types.NewAnalysisResult("fixture")
			const file = "smali/app/Reader.smali"
			r.Files[file] = &types.FileAnalysis{Path: file, IsAppCode: true, SmaliClass: class}
			loc := types.SourceLocation{File: file, Line: class.Methods[0].Invokes[1].Line}
			r.RuleMatches = []types.Match{{SourceLocation: loc, MethodName: class.Methods[0].Name, Pattern: "class loader",
				Metadata: map[string]string{"rule_id": "dropper_reflection_loading"}}}
			for i := 0; i < 2; i++ {
				RefreshTypedFindings(r)
				profile := rating.ComputeResultProfile(r)
				if p := profile.Scores; p.Malware != tc.want || p.Vulnerabilities != 0 || profile.OverallScore != tc.want {
					t.Fatalf("refresh %d: unexpected scores %+v", i, p)
				}
				if len(r.Findings) != 1 || int(r.RuleMatches[0].Score) != tc.want {
					t.Fatalf("raw and typed results disagree: %+v", r.RuleMatches)
				}
			}
			if tc.want == 0 {
				return
			}
			// Recovery can finish after the generic rule has already been rated.
			hash := strings.Repeat("a", 64)
			r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{{Depth: 1, Kind: "dex", SHA256: hash, Status: "verified",
				SourceProofKind: "static_code_reconstruction", Metadata: map[string]string{"source_path": "assets/[numeric-shards:1.png,2.mp4]", "algorithm": "natural numeric-order shard concatenation; verified"}}}}
			p := Pipeline{result: r}
			p.recordMediaLoaderTargets(&embeddedCodeIndex{hash: hash, source: "recovered.dex", classes: []embeddedCodeClass{{class: &types.SmaliClass{Name: "example.Reader"}}}})
			for i := 0; i < 2; i++ {
				RefreshTypedFindings(r)
				profile := rating.ComputeResultProfile(r)
				if profile.OverallScore != 70 || profile.Scores.Malware != 70 || profile.Scores.Vulnerabilities != 0 || r.FindingsByKind[finding.KindMalware] != 1 {
					t.Fatalf("recovered invocation counted incorrectly: %+v, %+v", profile, r.FindingsByKind)
				}
				for _, item := range r.Findings {
					if item.RuleID == "dropper_reflection_loading" && (item.Kind != finding.KindInventory || item.Severity != "info") {
						t.Fatalf("duplicate reflection assessment after recovery: %+v", item)
					}
				}
			}
		})
	}
}

func TestGenericLoaderRuleCannotRaiseMalwareRiskOrRestoreStaleHigh(t *testing.T) {
	for _, id := range []string{"dropper_dex_loading", "dropper_reflection_loading"} {
		t.Run(id, func(t *testing.T) {
			path := "smali/app/Plugin.smali"
			match := types.Match{SourceLocation: types.SourceLocation{File: path, Line: 12}, Categorized: types.Categorized{Category: types.CategoryMalwareCombo},
				Severity: types.SeverityHigh, Pattern: id, Text: "Dropper", Scored: types.Scored{Score: 82},
				Metadata: map[string]string{"rule_id": id, "finding_kind": "malware", "references": "MITRE ATT&CK Mobile: T1407", "tags": "dropper, evasion"}}
			r := types.NewAnalysisResult("plugin.apk")
			r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true}
			r.RuleMatches = []types.Match{match}
			r.Findings = []finding.Finding{finding.FromLegacy(finding.LegacyInput{RuleID: id, Kind: finding.KindMalware, Severity: "high", Category: string(types.CategoryMalwareCombo),
				Title: "Dropper", Location: finding.Location{File: path, Line: 12}})}
			RefreshTypedFindings(r)
			RefreshTypedFindings(r)
			if rating.ComputeResultProfile(r).OverallScore != 0 {
				t.Fatal("two capability APIs drove an application malware-risk verdict")
			}
			for _, item := range r.Findings {
				if item.Kind != finding.KindInventory || item.Severity != "info" || item.Category != string(types.CategoryDynamicLoad) ||
					item.Explanation == nil || item.Explanation.Status != "needs_context" || len(item.CWE) != 0 || strings.Contains(item.Title, "Dropper") {
					t.Fatalf("legacy result revived unsupported malware classification: %+v", item)
				}
			}
			raw := r.RuleMatches[0]
			if raw.Category != types.CategoryDynamicLoad || raw.Severity != types.SeverityInfo || raw.Score != 0 || raw.IsCritical ||
				strings.Contains(raw.Metadata["references"], "T1407") || strings.Contains(raw.Metadata["tags"], "dropper") {
				t.Fatalf("raw rule match kept conflicting attack classification: %+v", raw)
			}
		})
	}
}
