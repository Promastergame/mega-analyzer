package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestELFNetworkStringsAndABIEvidence(t *testing.T) {
	data := []byte("Label sample.example.com\x00https://sample.example.com/service?private=value\x00api.example.com:4900 diagnostic text\x00java.lang.String\x00api.example.com:99999\x00last.example.com")
	result := types.NewAnalysisResult("")
	for _, path := range []string{"lib/arm64-v8a/libexample.so", "lib/armeabi-v7a/libexample.so"} {
		file := &types.FileAnalysis{Path: path, Type: types.FileTypeNative}
		scanELFNetworkSection(data, 0x100, ".rodata", file, make(map[string]bool))
		if len(file.Matches) != 2 || file.Matches[0].Pattern != "sample.example.com" ||
			file.Matches[0].Metadata["file_offset"] != "0x119" || file.Matches[1].Pattern != "api.example.com:4900" {
			t.Fatalf("unexpected parsed ELF strings: %+v", file.Matches)
		}
		result.Files[path] = file
	}
	RefreshTypedFindings(result)
	RefreshTypedFindings(result)
	if len(result.Findings) != 1 {
		t.Fatalf("got %d findings after grouping both ABIs", len(result.Findings))
	}
	for _, item := range result.Findings {
		if len(item.Evidence) != 4 || len(item.Locations) != 2 || item.Occurrences != 4 || item.Kind != finding.KindInventory {
			t.Fatalf("rule/library group should retain both distinct addresses and ABIs: %+v", item)
		}
		for _, endpoint := range []string{"sample.example.com", "api.example.com:4900"} {
			count := 0
			for _, evidence := range item.Evidence {
				if evidence.Snippet == endpoint {
					count++
				}
			}
			if count != 2 {
				t.Fatalf("endpoint %q lost one ABI witness: %+v", endpoint, item.Evidence)
			}
		}
	}
}

func TestManifestVisibilityUsesAliasAndFilterScope(t *testing.T) {
	const content = `<manifest package="com.example.app" xmlns:android="http://schemas.android.com/apk/res/android">
<application>
  <activity android:name=".Setup" android:noHistory="true" android:excludeFromRecents="true" android:taskAffinity=""/>
  <activity-alias android:name=".Launcher" android:targetActivity=".Setup">
    <intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LEANBACK_LAUNCHER"/></intent-filter>
  </activity-alias>
  <receiver android:name=".Boot">
    <intent-filter android:priority="2147483647"><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter>
    <intent-filter><action android:name="android.intent.action.USER_PRESENT"/></intent-filter>
  </receiver>
</application></manifest>`
	ctx := makeCtx(content)
	ctx.FileType = types.FileTypeXML
	file := &types.FileAnalysis{Path: "AndroidManifest.xml"}
	NewVulnManifestDetector().Detect(ctx, file)
	var foundActivity, foundReceiver bool
	for _, match := range file.Matches {
		switch match.Metadata["rule_id"] {
		case "android.manifest.no_launcher_entry":
			t.Fatal("TV launcher alias belongs to the manifest's declared entry points")
		case "android.manifest.limited_activity_visibility":
			foundActivity = strings.Contains(match.Pattern, `taskAffinity=""`)
		case "android.manifest.lifecycle_receiver_max_priority":
			foundReceiver = strings.Contains(match.Pattern, "BOOT_COMPLETED") && !strings.Contains(match.Pattern, "USER_PRESENT")
		}
	}
	if !foundActivity || !foundReceiver {
		t.Fatalf("missing exact manifest observations: %+v", file.Matches)
	}
}

func TestDEXNativeCoverageIncludesClassesWithoutFindings(t *testing.T) {
	content := []byte(".method public native checks()V\n.end method\n.method public nativeUtility()V\n.end method\n")
	methods, native := dexMethodDeclarations(content)
	result := types.NewAnalysisResult("")
	result.Coverage.DEXMethods, result.Coverage.DEXNativeMethods = methods, native
	if item := dexNativeCoverage(result); item == nil || !strings.Contains(item.Description, "1 of 2") || item.Kind != finding.KindInventory {
		t.Fatalf("unexpected coverage without retained class results: %+v", item)
	}
}

func TestDEXNativeCoverageKeepsOneLocationPerABIMemberAcrossRefreshes(t *testing.T) {
	result := types.NewAnalysisResult("")
	result.Coverage.DEXMethods, result.Coverage.DEXNativeMethods = 2, 1
	result.Coverage.DEXMosaicBridge = "smali/RuntimeBridge.smali"
	for _, member := range []string{
		`lib\arm64-v8a\libmosaic.so`, "lib/arm64-v8a/libmosaic.so", `lib\armeabi-v7a\libmosaic.so`,
	} {
		result.Files[member] = &types.FileAnalysis{Type: types.FileTypeNative, Path: member}
	}
	RefreshTypedFindings(result)
	RefreshTypedFindings(result)
	if len(result.Findings) != 1 || len(result.Findings[0].Locations) != 4 {
		t.Fatalf("unexpected DEX method coverage locations: %+v", result.Findings)
	}
	for _, loc := range result.Findings[0].Locations {
		if strings.Contains(loc.File, "\\") {
			t.Fatalf("location was not normalized: %+v", loc)
		}
	}
}

func TestNativeURLInventorySupersedesOnlyTheMatchingSidecar(t *testing.T) {
	result := types.NewAnalysisResult("")
	const member = "lib/arm64-v8a/libexample.so"
	file := &types.FileAnalysis{Path: member, Type: types.FileTypeNative}
	scanELFNetworkSection([]byte("http://endpoint.example.com/first\x00"), 0x100, ".rodata", file, make(map[string]bool))
	result.Files[member] = file
	result.ArtifactFindings = []types.ArtifactFinding{
		{Path: member, Reason: "[network] Cleartext HTTP URL: string: http://endpoint.example.com/first (Evidence: string: same literal)", Severity: types.SeverityInfo},
		{Path: member, Reason: "[network] Cleartext HTTP URL: string: http://endpoint.example.com/second", Severity: types.SeverityInfo},
	}
	RefreshTypedFindings(result)
	if len(result.ArtifactFindings) != 1 || !strings.Contains(result.ArtifactFindings[0].Reason, "/second") || len(result.Findings) != 2 {
		t.Fatalf("unexpected sidecar and canonical findings: %+v / %+v", result.ArtifactFindings, result.Findings)
	}
}

func TestPrecisionPrunesOnlyLegacyDescriptionsOfTheSameLiteral(t *testing.T) {
	result := types.NewAnalysisResult("")
	const file = "smali/Config.smali"
	const resolver = "http://223.5.5.5/resolve?name=%s&type=A"
	const otherURL = "http://223.5.5.5/unrelated"
	aes := func(line int, pattern, rule string) types.Match {
		m := newMatch(types.CategoryEncryptedData, file, line, pattern, pattern, false)
		m.Metadata = map[string]string{"rule_id": rule}
		return m
	}
	dns := newMatch(types.CategoryNetworkEndpoint, file, 15, "Resolver URL", resolver, false)
	dns.Metadata = map[string]string{"rule_id": publicDNSURLRule}
	result.Files[file] = &types.FileAnalysis{Path: file, Matches: []types.Match{
		aes(4, "AES encryption", ""), aes(4, "AES_KEY", embeddedAESKeyCandidateRule),
		aes(5, "AES encryption", ""),
		newMatch(types.CategoryCleartextTraffic, file, 15, "HTTP URL", resolver, false), dns,
		newMatch(types.CategoryCleartextTraffic, file, 16, "HTTP URL", otherURL, false),
	}}
	removeRedundantStaticMatches(result)
	want := []string{"AES_KEY", "AES encryption", resolver, otherURL}
	got := result.Files[file].Matches
	if len(got) != len(want) {
		t.Fatalf("unexpected match count: %+v", got)
	}
	for i, m := range got {
		if m.Pattern != want[i] {
			t.Fatalf("unexpected match %d: %+v", i, m)
		}
	}
}
