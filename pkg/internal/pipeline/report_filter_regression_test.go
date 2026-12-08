package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

func TestFilterRemovesRejectedAndAggregatedMatchesFromFinalReports(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	path := "smali/app/Billing.smali"
	file := &types.FileAnalysis{Path: path, Type: types.FileTypeSmali, IsAppCode: true}
	for line := 1; line <= 8; line++ {
		file.Matches = append(file.Matches, types.Match{SourceLocation: types.SourceLocation{File: path, Line: line},
			Categorized: types.Categorized{Category: types.CategoryBillingClient},
			Scored:      types.Scored{Score: 8}, Pattern: "billing integration"})
	}
	file.Matches = append(file.Matches, types.Match{SourceLocation: types.SourceLocation{File: path, Line: 10},
		Categorized: types.Categorized{Category: types.CategoryAdShow}, Pattern: "below threshold"})
	file.Matches = append(file.Matches, types.Match{SourceLocation: types.SourceLocation{File: path, Line: 11},
		Categorized: types.Categorized{Category: types.CategoryAdNetwork}, Pattern: "below threshold beyond log limit"})
	result.Files[path] = file
	cfg := &config.Config{FPFilter: config.FPFilterConfig{Enabled: true, MinScore: 0.55, SuppressedLimit: 1}}
	p := &Pipeline{result: result, config: cfg}
	p.runFPFilter()
	if len(file.Matches) != 5 {
		t.Fatalf("rejected records remained in source matches: %+v", file.Matches)
	}
	p.buildTypedFindings()
	view := report.NewViewBuilder(result, report.DefaultOptions()).BuildHTMLView(report.DefaultHTMLOptions())
	if len(view.Matches) != 5 || view.Report.Stats.PatternMatches != 5 {
		t.Fatalf("report resurrected rejected matches: snippets=%d stats=%+v", len(view.Matches), view.Report.Stats)
	}
	for _, item := range view.Report.TypedFindings {
		if strings.Contains(item.Title, "below threshold") {
			t.Fatal("rejected match returned as a typed finding")
		}
	}
}

func TestFilteredSDKRecordsDoNotCreateApplicationAttackSurface(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	path := "smali/com/unity3d/ads/core/domain/billing/StoreBilling.smali"
	result.Files[path] = &types.FileAnalysis{Path: path, Type: types.FileTypeSmali, IsAppCode: true,
		Matches: []types.Match{{SourceLocation: types.SourceLocation{File: path, Line: 619},
			Categorized: types.Categorized{Category: types.CategoryBillingClient},
			Scored:      types.Scored{Score: 8}, Pattern: "App code calls Unity Ads.fetchProductDetails"}}}
	p := &Pipeline{result: result, config: &config.Config{FPFilter: config.FPFilterConfig{Enabled: true, MinScore: 0.55}}}
	p.runFPFilter()
	p.buildTypedFindings()
	view := report.NewViewBuilder(result, report.DefaultOptions()).BuildHTMLView(report.DefaultHTMLOptions())
	if len(view.Matches) != 0 || len(view.Report.Detections.Groups) != 0 || len(view.Report.RiskSummary.AttackSurface) != 0 {
		t.Fatalf("filtered SDK match leaked into final application sections: %+v", view.Report.RiskSummary)
	}
}

func TestArchiveCoverageAndHidingDoNotSetVulnerabilityScore(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	for _, reason := range []string{
		"[ARCHIVE_NONRESOURCE_ENTRIES_SKIPPED] AndroidManifest.xml: invalid CRC (0 marked as encrypted)",
		"[ARCHIVE_MANIFEST_ENTRY_RECOVERED] AndroidManifest.xml recovered from LFH/CD",
		"[ARCHIVE_PATH_LIMIT_ENTRIES_RELOCATED] 15 paths relocated",
		"[ARCHIVE_FAKE_ENCRYPTED_ENTRY_RECOVERED] classes.dex recovered",
	} {
		result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{Path: "fixture.apk", Reason: reason, Severity: types.SeverityHigh})
	}
	(&Pipeline{result: result}).buildTypedFindings()
	profile := rating.ComputeResultProfile(result)
	if profile.Scores.Vulnerabilities != 0 || profile.Scores.Malware == 0 {
		t.Fatalf("ZIP anti-analysis or coverage became application vulnerability: %+v", profile.Scores)
	}
}

func TestInfoZipSlipCannotHideIndependentTraversalFlow(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	path := "smali/net/love/claw/Ttasksave.smali"
	result.Files[path] = &types.FileAnalysis{Path: path, Type: types.FileTypeSmali, IsAppCode: true,
		Matches: []types.Match{{SourceLocation: types.SourceLocation{File: path, Line: 256},
			Categorized: types.Categorized{Category: types.CategoryZipSlip}, Severity: types.SeverityInfo,
			Pattern: "ZIP extraction review", MethodName: "extract"}}}
	result.DataFlows = []types.DataFlowFinding{{Category: "path_traversal", Severity: "high", Confidence: 0.95,
		Source:   "Ljava/util/zip/ZipEntry;->getName()Ljava/lang/String;",
		Sink:     "Ljava/io/FileOutputStream;-><init>(Ljava/io/File;)V",
		Location: types.SourceLocation{File: path, Line: 370, Method: "Lnet/love/claw/Ttasksave;->extract()V"}}}
	(&Pipeline{result: result}).buildTypedFindings()
	for _, item := range result.Findings {
		if item.RuleID == "dataflow.path_traversal" && item.Kind == finding.KindVulnerability && item.Severity == "high" {
			return
		}
	}
	t.Fatalf("INFO zip-slip hid the source-to-write finding: %+v", result.Findings)
}

func TestLibraryInternalCallsAreNotApplicationCalls(t *testing.T) {
	detector := NewLibraryCallDetector()
	content := []byte("invoke-virtual {v0}, Lcom/unity3d/ads/core/Billing;->fetchProductDetails()V")
	for _, path := range []string{"smali/com/unity3d/ads/core/StoreBilling.smali", "smali_classes3/com/unity3d/scar/Adapter.smali"} {
		file := &types.FileAnalysis{Path: path}
		detector.Detect(&FileDetectContext{Path: path, Content: content, ContentLower: []byte(strings.ToLower(string(content))),
			IsAppCode: true, FileType: types.FileTypeSmali}, file)
		if len(file.Matches) != 0 {
			t.Fatalf("SDK internal call labelled application call: %+v", file.Matches)
		}
	}
	path := "smali/app/Main.smali"
	file := &types.FileAnalysis{Path: path}
	detector.Detect(&FileDetectContext{Path: path, Content: content, ContentLower: []byte(strings.ToLower(string(content))),
		IsAppCode: true, FileType: types.FileTypeSmali}, file)
	if len(file.Matches) != 1 {
		t.Fatal("actual application-to-SDK call was lost")
	}
}

func TestLocaleRulesShareSDKFilterAndDeduplicateAppSites(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	app, sdk := "smali/app/Device.smali", "smali/com/unity3d/ads/AndroidDynamicDeviceInfoDataSource.smali"
	for _, path := range []string{app, sdk} {
		for _, rule := range []string{"bank_evasion_geo_targeting", "evasion_country_check"} {
			result.RuleMatches = append(result.RuleMatches, types.Match{
				SourceLocation: types.SourceLocation{File: path, Line: 619}, Pattern: rule,
				Metadata: map[string]string{"rule_id": rule, "finding_kind": "inventory"}})
		}
	}
	filterLocaleRuleObservations(result)
	if len(result.RuleMatches) != 1 || result.RuleMatches[0].File != app || result.RuleMatches[0].Pattern != "evasion_country_check" {
		t.Fatalf("duplicated or SDK-only country observation retained: %+v", result.RuleMatches)
	}
}

func TestResolvedUnsafeSDKWebViewReachesTypedFindingsAndScore(t *testing.T) {
	matches := runWebViewAST(t, `.class public Lcom/unity3d/ads/Web;
.method public load()V
    .locals 2
    const/4 v1, 0x1
    invoke-virtual {v0, v1}, Landroid/webkit/WebSettings;->setAllowUniversalAccessFromFileURLs(Z)V
    return-void
.end method`)
	path := "smali/com/unity3d/ads/Web.smali"
	for i := range matches {
		matches[i].File = path
	}
	result := types.NewAnalysisResult("fixture.apk")
	result.Files[path] = &types.FileAnalysis{Path: path, Type: types.FileTypeSmali, IsLibrary: true, Matches: matches}
	p := &Pipeline{result: result, config: &config.Config{FPFilter: config.FPFilterConfig{Enabled: true, MinScore: 0.55}}}
	p.runFPFilter()
	p.buildTypedFindings()
	for _, item := range result.Findings {
		if item.Category == string(types.CategoryWebViewFileAccess) && item.Kind == finding.KindVulnerability {
			if rating.ComputeResultProfile(result).Scores.Vulnerabilities == 0 {
				t.Fatal("unsafe SDK setting was excluded from vulnerability score")
			}
			return
		}
	}
	t.Fatalf("resolved true WebView setting disappeared in SDK: %+v", result.Findings)
}

func TestZipSlipDedupRequiresSameMethodAndActionableFinding(t *testing.T) {
	result := types.NewAnalysisResult("fixture.apk")
	path := "smali/app/Zip.smali"
	file := &types.FileAnalysis{Path: path, IsAppCode: true, Matches: []types.Match{{
		SourceLocation: types.SourceLocation{File: path, Line: 20},
		Categorized:    types.Categorized{Category: types.CategoryZipSlip}, Severity: types.SeverityHigh, MethodName: "extract"}}}
	result.Files[path] = file
	p := &Pipeline{result: result}
	flow := types.DataFlowFinding{Category: "path_traversal", Source: "Ljava/util/zip/ZipEntry;->getName()Ljava/lang/String;",
		Location: types.SourceLocation{File: path, Line: 30, Method: "Lapp/Zip;->extract()V"}}
	if !p.zipSlipCoversDataFlow(flow) {
		t.Fatal("same-method archive finding was not deduplicated")
	}
	flow.Location.Method = "Lapp/Zip;->other()V"
	if p.zipSlipCoversDataFlow(flow) {
		t.Fatal("another method's independent traversal was hidden")
	}
	flow.Location.Method = "Lapp/Zip;->extract()V"
	file.Matches[0].Severity = types.SeverityInfo
	if p.zipSlipCoversDataFlow(flow) {
		t.Fatal("informational candidate suppressed an actionable flow")
	}
}

func TestSemanticTrustAllTLSInSDKIsNotBoilerplate(t *testing.T) {
	ctx, file := qualityContext("smali/com/unity3d/ads/TrustAll.smali", `.class public Lcom/unity3d/ads/TrustAll;
.super Ljava/lang/Object;
.implements Ljavax/net/ssl/X509TrustManager;
.method public checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V
.registers 3
return-void
.end method`, types.FileTypeSmali)
	NewVulnNetworkDetector().Detect(ctx, file)
	file.IsAppCode, file.IsLibrary = false, true
	result := types.NewAnalysisResult("fixture.apk")
	result.Files[file.Path] = file
	p := &Pipeline{result: result, config: &config.Config{FPFilter: config.FPFilterConfig{Enabled: true, MinScore: 0.55}}}
	p.runFPFilter()
	p.buildTypedFindings()
	for _, item := range result.Findings {
		if item.Category == string(types.CategoryInsecureTLS) && item.Kind == finding.KindVulnerability && item.Severity == "high" {
			return
		}
	}
	t.Fatalf("semantic trust-all implementation lost in SDK filtering: %+v", result.Findings)
}
