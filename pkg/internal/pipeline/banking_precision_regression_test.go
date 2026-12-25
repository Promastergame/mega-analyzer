package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

func TestResourceDatabaseURLSurvivesWithoutFinding(t *testing.T) {
	path := "res/values/strings.xml"
	file := &types.FileAnalysis{Path: path, Type: types.FileTypeXML}
	retainResourceNetworkReferences(file, []byte(`<resources>
<string name="firebase_database_url"><![CDATA[https://mparivahan-fixture.firebaseio.com]]></string>
<string name="documentation">https://firebase.google.com/docs</string>
</resources>`))
	if len(file.NetworkReferences) != 2 || file.NetworkReferences[0].Line != 2 || file.NetworkReferences[0].Source != "string/firebase_database_url" {
		t.Fatalf("resource URL provenance missing: %+v", file.NetworkReferences)
	}
	p := &Pipeline{config: config.DefaultConfig(), stats: NewPipelineStats(), result: types.NewAnalysisResult("fixture.apk")}
	p.collectResult(file)
	if p.result.Files[path] == nil || p.result.Stats.TotalMatches != 0 {
		t.Fatal("URL-only XML was dropped or became a threat match")
	}
	ctx := buildRuleContext(p.result)
	if ctx.Sources["string"][file.NetworkReferences[0].URL].Line != 2 {
		t.Fatal("resource endpoint did not reach rules with source provenance")
	}
	view := report.NewViewBuilder(p.result, report.DefaultOptions()).Build()
	if len(view.NetworkIndicators) == 0 || view.NetworkIndicators[0].Recovered {
		t.Fatalf("resource reference absent or falsely labelled decrypted: %+v", view.NetworkIndicators)
	}
}

func TestPasswordDrawablesNeverBecomeLayoutSignals(t *testing.T) {
	for _, path := range []string{"res/drawable/$avd_show_password__0.xml", "res/drawable-v24/$avd_hide_password__1.xml", "res/drawable/design_password_eye.xml", "assets/password.xml"} {
		ctx := &FileDetectContext{Path: path, FileType: types.FileTypeXML}
		file := &types.FileAnalysis{Path: path}
		detector := NewOverlayDetector()
		detector.detectSuspiciousLayoutName(ctx, file)
		if len(file.Matches) != 0 || len(detector.Signals()) != 0 {
			t.Fatalf("non-layout %s created overlay evidence", path)
		}
	}
	file := &types.FileAnalysis{Path: "res/layout-land/bank_password.xml"}
	NewOverlayDetector().detectSuspiciousLayoutName(&FileDetectContext{Path: file.Path}, file)
	if len(file.Matches) != 1 {
		t.Fatal("actual layout-name review signal was lost")
	}
}

func TestURLDecoderIsNotStringObfuscation(t *testing.T) {
	file := &types.FileAnalysis{Path: "smali/app/FileUtil.smali", SmaliClass: &types.SmaliClass{Methods: []types.SmaliMethod{{
		Invokes: []types.Invoke{{SourceLocation: types.SourceLocation{Line: 171}, Class: "Ljava/net/URLDecoder;", Method: "decode"}},
	}}}}
	file.Matches = []types.Match{
		{SourceLocation: types.SourceLocation{Line: 171}, Categorized: types.Categorized{Category: types.CategoryObfuscatedString}, Pattern: "decode("},
		{SourceLocation: types.SourceLocation{Line: 200}, Categorized: types.Categorized{Category: types.CategoryObfuscatedString}, Pattern: "decryptString", Text: "decryptString"},
	}
	gateFileMatches(file)
	if len(file.Matches) != 1 || file.Matches[0].Line != 200 {
		t.Fatalf("ordinary codec retained or independent decryption hidden: %+v", file.Matches)
	}
}

func TestManifestBooleanInventoryNamesItsAttribute(t *testing.T) {
	ctx, file := manifestTestCtx("AndroidManifest.xml", `<manifest package="app.test"><application android:allowBackup="true" android:usesCleartextTraffic="true" android:debuggable="true"/></manifest>`)
	NewManifestInfoDetector().Detect(ctx, file)
	for _, match := range file.Matches {
		if match.Pattern == "true" {
			t.Fatalf("bare boolean is not identifiable manifest evidence: %+v", match)
		}
	}
}

func TestManifestZIPRecoveryRetainsEvasionWeight(t *testing.T) {
	item := typedFindingFromArtifact(types.ArtifactFinding{Path: "fixture.apk", Severity: types.SeverityHigh,
		Reason: "[ARCHIVE_MANIFEST_ENTRY_RECOVERED] Structurally validated manifest despite ZIP metadata mismatch"})
	if item.Kind != finding.KindMalware || item.Severity != "high" || item.Category != string(types.CategoryAntiAnalysis) || item.Explanation == nil {
		t.Fatalf("manifest recovery lost anti-parser indicator: %+v", item)
	}
	if !strings.Contains(strings.Join(item.Explanation.Limitations, " "), "accidental") {
		t.Fatal("archive damage was asserted to prove deliberate tampering")
	}
}

func TestRecoveryBudgetPreventsCompletePhantomClaim(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.Coverage.AnalyzedClasses = 100
	r.CodeRecovery = &types.CodeRecoverySummary{Status: "incomplete", Budgeted: 1,
		UnresolvedComponents: []types.UnresolvedManifestComponent{{Class: "app.Missing", Kind: "service"}}}
	if items := phantomComponentFindings(r); len(items) != 0 {
		t.Fatalf("limited recovery claimed complete absence: %+v", items)
	}
	r.CodeRecovery.HighEntropyAssets = []types.HighEntropyAsset{{Path: "assets/payload"}}
	items := phantomComponentFindings(r)
	if len(items) != 1 || items[0].Explanation == nil || !strings.Contains(items[0].Explanation.Summary, "incomplete") || strings.Contains(items[0].Explanation.Summary, "completed without") {
		t.Fatalf("coverage limitation was lost in corroborated finding: %+v", items)
	}
}

func TestManyDEXFilesNeedPaddingEvidenceForRisk(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	r.Run = &types.RunMetadata{APKArchive: &types.APKArchiveInfo{DEXEntries: 63}}
	r.CodeRecovery = &types.CodeRecoverySummary{Status: "incomplete", Budgeted: 1}
	items := apkArchiveObservations(r)
	if len(items) != 1 || items[0].Kind != finding.KindInventory || !strings.Contains(items[0].Explanation.Summary, "incomplete") {
		t.Fatalf("file count alone asserted malicious padding: %+v", items)
	}
	r.Run.APKArchive.EmptyDEXEntries = 50
	items = apkArchiveObservations(r)
	if len(items) != 2 || items[1].RuleID != "android.archive.empty_dex_padding" || items[1].Severity != "medium" {
		t.Fatalf("empty DEX padding evidence lost: %+v", items)
	}
}

func TestFirebaseTransportIsSDKInventoryWhileAppSocketRemains(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	for _, path := range []string{"classes55.dex!/smali/com/google/firebase/database/connection/WebsocketConnection.smali", "smali/app/Socket.smali"} {
		r.RuleMatches = append(r.RuleMatches, types.Match{SourceLocation: types.SourceLocation{File: path},
			Metadata: map[string]string{"rule_id": "rat_reverse_connection", "finding_kind": "inventory"}})
	}
	normalizeSDKTransportRules(r)
	if r.RuleMatches[0].Category != types.CategoryNetwork || r.RuleMatches[0].Metadata["original_rule_id"] != "rat_reverse_connection" || r.RuleMatches[0].Metadata["filter_reason"] == "" {
		t.Fatalf("SDK transport lacked contextual inventory: %+v", r.RuleMatches[0])
	}
	if r.RuleMatches[1].Metadata["rule_id"] != "rat_reverse_connection" {
		t.Fatal("custom app socket evidence was reclassified as SDK")
	}
}
