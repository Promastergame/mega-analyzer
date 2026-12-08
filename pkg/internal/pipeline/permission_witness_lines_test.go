package pipeline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

func permissionLineManifest() []byte {
	lines := make([]string, 20)
	for i := range lines {
		lines[i] = "  "
	}
	lines[0] = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app.example">`
	lines[4] = `  <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED"/>`
	lines[6] = `  <uses-permission android:name="android.permission.INTERNET"/>`
	lines[16] = `  <uses-permission android:name="android.permission.READ_SMS"/>`
	lines[18] = `  <application/>`
	lines[19] = `</manifest>`
	return []byte(strings.Join(lines, "\r\n"))
}

func assertPermissionDeclarationLines(t *testing.T, sources map[string]rules.EvidenceSource) {
	t.Helper()
	for permission, line := range map[string]int{
		"android.permission.READ_SMS": 17, "android.permission.RECEIVE_BOOT_COMPLETED": 5, "android.permission.INTERNET": 7,
	} {
		source := sources[permission]
		if source.File != "AndroidManifest.xml" || source.Line != line || source.Snippet != permission {
			t.Fatalf("permission %s cites metadata/root rather than declaration line %d: %+v", permission, line, source)
		}
	}
}

func TestPermissionRuleWitnessesRetainDeclarationLinesWithAndWithoutExtractedFile(t *testing.T) {
	root := t.TempDir()
	data := permissionLineManifest()
	if err := os.WriteFile(filepath.Join(root, "AndroidManifest.xml"), data, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := createDetectorCtx("AndroidManifest.xml", data, types.FileTypeXML)
	file := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(data)))
	NewManifestInfoDetector().Detect(ctx, file)
	file.XMLData = &types.XMLAnalysis{Permissions: []string{
		"android.permission.READ_SMS", "android.permission.RECEIVE_BOOT_COMPLETED", "android.permission.INTERNET",
	}}
	result := types.NewAnalysisResult(root)
	result.Files[file.Path] = file
	for _, available := range []bool{true, false} {
		if !available {
			if err := os.Remove(filepath.Join(root, "AndroidManifest.xml")); err != nil {
				t.Fatal(err)
			}
		}
		global := buildRuleContext(result)
		assertPermissionDeclarationLines(t, global.Sources["permission"])
		engine := rules.NewEngine()
		if err := engine.LoadRulesFromBytes("fixture", []byte(`{"category":"fixture","rules":[{"id":"fixture.profile","name":"Permission profile","category":"malware","severity":"critical","score":90,"enabled":true,"logic":"and","conditions":[{"type":"permission","value":"android.permission.READ_SMS"},{"type":"permission","value":"android.permission.RECEIVE_BOOT_COMPLETED"},{"type":"permission","value":"android.permission.INTERNET"}]}]}`)); err != nil {
			t.Fatal(err)
		}
		matches := engine.EvaluateGlobalRules(global)
		if len(matches) != 1 {
			t.Fatalf("fixture did not retain declaration-profile semantics: %+v", matches)
		}
		item := typedFindingFromMatch(buildRuleMatch(matches[0]), "")
		if item.Kind != finding.KindInventory || item.Severity != "info" {
			t.Fatalf("line provenance raised permission declarations to risk: %+v", item)
		}
		got := map[string]rules.EvidenceSource{}
		for _, evidence := range item.Evidence {
			got[evidence.Snippet] = rules.EvidenceSource{File: evidence.Location.File, Line: evidence.Location.Line, Snippet: evidence.Snippet}
		}
		assertPermissionDeclarationLines(t, got)
	}
}

func TestPermissionProfilePrimaryLocationUsesSupportingDeclaration(t *testing.T) {
	data := permissionLineManifest()
	ctx := createDetectorCtx("AndroidManifest.xml", data, types.FileTypeXML)
	file := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(data)))
	NewPermissionRiskEngine().Detect(ctx, file)
	for _, match := range file.Matches {
		if match.Metadata["rule_id"] != "manifest.permission_profile.sms_boot_internet" {
			continue
		}
		if match.File != "AndroidManifest.xml" || match.Line != 17 || match.Severity != types.SeverityInfo || match.IsCritical {
			t.Fatalf("profile points to line zero/root or changed semantics: %+v", match)
		}
		got := map[string]rules.EvidenceSource{}
		for _, evidence := range match.Evidence {
			got[evidence.Snippet] = rules.EvidenceSource{File: evidence.Location.File, Line: evidence.Location.Line, Snippet: evidence.Snippet}
		}
		assertPermissionDeclarationLines(t, got)
		return
	}
	t.Fatal("expected sms_boot_internet declaration profile")
}

func TestRuleSourceEnrichmentCannotReplaceAnExternalArtifact(t *testing.T) {
	ctx := newSourceRuleContext()
	value := "android.permission.INTERNET"
	addRuleSource(ctx, "permission", value, rules.EvidenceSource{File: "AndroidManifest.xml", Snippet: value})
	addRuleSource(ctx, "permission", value, rules.EvidenceSource{File: "reference/AndroidManifest.xml", Line: 99, Snippet: value})
	if ctx.Sources["permission"][value].Line != 0 {
		t.Fatal("another manifest supplied a declaration location")
	}
	addRuleSource(ctx, "permission", value, rules.EvidenceSource{File: "./AndroidManifest.xml", Line: 7, Snippet: value})
	if ctx.Sources["permission"][value].Line != 7 || len(ctx.Permissions) != 1 {
		t.Fatal("same-artifact precise witness was not enriched once")
	}
}
