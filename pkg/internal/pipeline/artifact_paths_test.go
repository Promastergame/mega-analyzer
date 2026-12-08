package pipeline

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/evidencegraph"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestArtifactPathIdentityRespectsRootAndVirtualBoundaries(t *testing.T) {
	for _, tc := range []struct{ name, root, source, want string }{
		{"relative member", `C:\Temp\apk_extract_1`, `AndroidManifest.xml`, `AndroidManifest.xml`},
		{"absolute member", `C:\Temp\apk_extract_1`, `C:\Temp\apk_extract_1\AndroidManifest.xml`, `AndroidManifest.xml`},
		{"windows root spelling", `C:\Temp\apk_extract_1`, `c:/temp/apk_extract_1/AndroidManifest.xml`, `AndroidManifest.xml`},
		{"drive root", `C:\`, `C:\AndroidManifest.xml`, `AndroidManifest.xml`},
		{"prefix sibling", `C:\Temp\apk_extract_1`, `C:\Temp\apk_extract_12\AndroidManifest.xml`, `C:/Temp/apk_extract_12/AndroidManifest.xml`},
		{"external manifest", `C:\Temp\apk_extract_1`, `F:\reference\AndroidManifest.xml`, `F:/reference/AndroidManifest.xml`},
		{"escape", `C:\Temp\apk_extract_1`, `C:\Temp\apk_extract_1\..\reference\AndroidManifest.xml`, `C:/Temp/reference/AndroidManifest.xml`},
		{"virtual code", `C:\Temp\apk_extract_1`, `recovered_code\hash.dex#code\com\a\B.smali`, `recovered_code/hash.dex#code/com/a/B.smali`},
		{"absolute virtual code", `C:\Temp\apk_extract_1`, `C:\Temp\apk_extract_1\recovered_code\hash.dex#code\com\a\B.smali`, `recovered_code/hash.dex#code/com/a/B.smali`},
		{"unc member", `\\server\share\apk`, `\\server\share\apk\AndroidManifest.xml`, `AndroidManifest.xml`},
		{"other unc share", `\\server\share\apk`, `\\server\other\apk\AndroidManifest.xml`, `//server/other/apk/AndroidManifest.xml`},
		{"synthetic identity", `C:\Temp\apk_extract_1`, `rule:manifest.permission_profile`, `rule:manifest.permission_profile`},
		{"uri", `C:\Temp\apk_extract_1`, `https://example.invalid/source`, `https://example.invalid/source`},
		{"empty location", `C:\Temp\apk_extract_1`, ``, ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := canonicalArtifactPath(tc.root, tc.source); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestArtifactRuleFingerprintDoesNotDependOnExtractionDirectory(t *testing.T) {
	var fingerprint string
	for _, root := range []string{`C:\Temp\apk_extract_101`, `C:\Temp\apk_extract_202`} {
		result := types.NewAnalysisResult(root)
		result.RuleMatches = []types.Match{{
			SourceLocation: types.SourceLocation{File: root + `\AndroidManifest.xml`, Line: 3},
			Pattern:        "fixture.permission", Text: "Permission declaration",
			Metadata: map[string]string{"rule_id": "fixture.permission", "finding_kind": "inventory"},
		}}
		normalizeArtifactPaths(result)
		(&Pipeline{result: result}).buildTypedFindings()
		if len(result.Findings) != 1 {
			t.Fatalf("lost canonical declaration: %+v", result.Findings)
		}
		got := result.Findings[0].Fingerprint
		if fingerprint != "" && got != fingerprint {
			t.Fatal("finding fingerprint depends on random extraction directory")
		}
		fingerprint = got
	}
}

func TestArtifactPathsUnifyEvidenceWithoutLosingExternalManifest(t *testing.T) {
	root := t.TempDir()
	abs := filepath.Join(root, "AndroidManifest.xml")
	external := filepath.Join(t.TempDir(), "AndroidManifest.xml")
	result := types.NewAnalysisResult(root)
	result.Files["AndroidManifest.xml"] = &types.FileAnalysis{Path: "AndroidManifest.xml", Matches: []types.Match{{
		SourceLocation: types.SourceLocation{File: "AndroidManifest.xml", Line: 1},
		Categorized:    types.Categorized{Category: types.CategoryManifestInfo},
		Pattern:        "package", Text: "Package declaration",
	}}}
	result.RuleMatches = []types.Match{{
		SourceLocation: types.SourceLocation{File: abs, Line: 2},
		Categorized:    types.Categorized{Category: types.CategoryManifestInfo},
		Pattern:        "fixture.permission", Text: "Permission declaration",
		Metadata: map[string]string{"rule_id": "fixture.permission", "finding_kind": "inventory", "matched_file": abs},
		Evidence: []finding.Evidence{finding.NewEvidence("rule_permission", "Declaration", "INTERNET", finding.Location{File: abs, Line: 2})},
	}}
	result.Correlations = []types.Correlation{{Files: []string{abs, "AndroidManifest.xml", external}}}
	result.Hotspots = []types.Hotspot{{Path: abs}}
	result.DataFlows = []types.DataFlowFinding{{Location: types.SourceLocation{File: abs}, Path: []types.DataFlowStep{{File: abs}}}}
	normalizeArtifactPaths(result)
	p := &Pipeline{result: result}
	p.buildTypedFindings()
	// Context audits can attach evidence after raw match conversion.
	result.Findings[0].Evidence = append(result.Findings[0].Evidence,
		finding.NewEvidence("manifest_context", "Additional declaration", "receiver", finding.Location{File: abs}))
	result.Findings[0].Steps = []finding.Step{{File: abs, Method: "context"}}
	result.Findings = append(result.Findings, finding.FromLegacy(finding.LegacyInput{
		RuleID: "fixture.external", Kind: finding.KindInventory, Title: "External reference", Location: finding.Location{File: external},
	}))
	normalizeArtifactPaths(result)
	before, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	normalizeArtifactPaths(result)
	after, err := json.Marshal(result)
	if err != nil || string(before) != string(after) {
		t.Fatal("normalization is not idempotent")
	}
	if result.RuleMatches[0].File != "AndroidManifest.xml" || result.RuleMatches[0].Evidence[0].Location.File != "AndroidManifest.xml" ||
		result.RuleMatches[0].Metadata["matched_file"] != "AndroidManifest.xml" || result.DataFlows[0].Path[0].File != "AndroidManifest.xml" {
		t.Fatal("absolute raw/rule/data-flow witness escaped canonicalization")
	}
	for _, item := range result.Findings {
		for _, provenance := range item.Provenance {
			if strings.Contains(provenance.SourceArtifact, filepath.ToSlash(root)) {
				t.Fatal("typed provenance leaked extraction root")
			}
		}
	}
	graph := evidencegraph.Build(result)
	counts := make(map[string]int)
	for _, node := range graph.Nodes {
		if node.Kind == "file" {
			counts[node.Path]++
		}
	}
	if len(counts) != 2 || counts["AndroidManifest.xml"] != 1 || counts[filepath.ToSlash(external)] != 1 {
		t.Fatalf("graph split one archive member or collapsed an external basename: %+v", counts)
	}
}

func TestPipelineManifestRuleSourcesShareArchiveIdentity(t *testing.T) {
	root := t.TempDir()
	manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app.example">
<uses-sdk android:minSdkVersion="16" android:targetSdkVersion="21"/>
<uses-permission android:name="android.permission.INTERNET"/>
<uses-permission android:name="android.permission.READ_SMS"/>
<uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED"/>
<application/></manifest>`
	if err := os.WriteFile(filepath.Join(root, "AndroidManifest.xml"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := NewPipeline(leanPipelineConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	witnesses := 0
	for _, match := range result.RuleMatches {
		for _, evidence := range match.Evidence {
			if evidence.Type == "rule_permission" {
				witnesses++
				if evidence.Location.File != "AndroidManifest.xml" {
					t.Fatalf("global rule retained extraction path: %+v", evidence)
				}
			}
		}
	}
	if witnesses == 0 {
		t.Fatal("fixture did not exercise manifest-backed global rule evidence")
	}
	fileNodes := 0
	for _, node := range result.EvidenceGraph.Nodes {
		if node.Kind == "file" && strings.HasSuffix(node.Path, "AndroidManifest.xml") {
			fileNodes++
			if node.Path != "AndroidManifest.xml" {
				t.Fatalf("manifest graph node has a noncanonical path: %+v", node)
			}
		}
	}
	if fileNodes != 1 {
		t.Fatalf("expected one manifest file identity, got %d", fileNodes)
	}
}

func TestRefreshServiceEvidenceKeepsCanonicalManifestIdentity(t *testing.T) {
	manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example"><application><service android:name=".Collector"/></application></manifest>`
	result := serviceContextResult(t, manifest,
		&types.SmaliClass{Name: "Lcom/example/Collector;", SuperClass: "Landroid/app/Service;"})
	result.Files["AndroidManifest.xml"] = &types.FileAnalysis{Path: "AndroidManifest.xml", Matches: []types.Match{{
		SourceLocation: types.SourceLocation{File: "AndroidManifest.xml", Line: 1},
		Categorized:    types.Categorized{Category: types.CategoryManifestInfo}, Text: "Package declaration", Pattern: "com.example",
	}}}
	(&Pipeline{result: result}).buildTypedFindings()
	normalizeArtifactPaths(result)
	external := filepath.Join(t.TempDir(), "AndroidManifest.xml")
	result.Findings = append(result.Findings, finding.FromLegacy(finding.LegacyInput{
		RuleID: "fixture.external", Kind: finding.KindInventory, Title: "External reference", Location: finding.Location{File: external},
	}))
	for i := 0; i < 2; i++ {
		RefreshTypedFindings(result)
		declarations := 0
		for _, item := range result.Findings {
			for _, evidence := range item.Evidence {
				if evidence.Type != "manifest_service_declaration" {
					continue
				}
				declarations++
				if evidence.Location.File != "AndroidManifest.xml" {
					t.Fatalf("late refresh resurrected extraction-root service evidence: %+v", evidence)
				}
			}
		}
		if declarations != 1 {
			t.Fatalf("refresh lost or duplicated service declaration: %d", declarations)
		}
		graph := evidencegraph.Build(result)
		local, outside := 0, 0
		for _, node := range graph.Nodes {
			if strings.Contains(node.Path, filepath.ToSlash(result.TargetDir)) {
				t.Fatalf("late-refresh graph contains extraction path: %+v", node)
			}
			if node.Kind == "file" && node.Path == "AndroidManifest.xml" {
				local++
			}
			if node.Kind == "file" && node.Path == filepath.ToSlash(external) {
				outside++
			}
		}
		if local != 1 || outside != 1 {
			t.Fatalf("refresh split the manifest identity or collapsed an external file: local=%d external=%d", local, outside)
		}
	}
}
