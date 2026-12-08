package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestAPKArchiveRequiresCorroboratedAnomaliesForMalware(t *testing.T) {
	// The resource-prefix trick (>=32 descendants below the arsc file path)
	// and a manifest decompression bomb are each independently strong
	// anti-analysis signals — together they are scored as malware (checker
	// round D); a small descendant tree without a bomb stays informational.
	info := &types.APKArchiveInfo{ResourceTableDescendants: 40, ManifestCompressedBytes: 10 << 10,
		ManifestUncompressedBytes: 6 << 20}
	result := &types.AnalysisResult{Run: &types.RunMetadata{APKArchive: info}}
	if items := apkArchiveObservations(result); len(items) != 1 || items[0].Kind != finding.KindMalware || items[0].Severity != "medium" {
		t.Fatalf("prefix trick + manifest bomb were not scored as malware: %+v", items)
	}
	result.Coverage.SkippedAPKResources = 40
	if items := apkArchiveObservations(result); len(items) != 1 || items[0].Kind != finding.KindMalware || items[0].Severity != "high" {
		t.Fatalf("combined integrity anomalies were not scored: %+v", items)
	}
	small := &types.APKArchiveInfo{ResourceTableDescendants: 4, ManifestCompressedBytes: 10 << 10,
		ManifestUncompressedBytes: 11 << 10}
	smallResult := &types.AnalysisResult{Run: &types.RunMetadata{APKArchive: small}}
	if items := apkArchiveObservations(smallResult); len(items) != 1 || items[0].Kind != finding.KindInventory {
		t.Fatalf("minor layout anomaly became malware: %+v", items)
	}
}

func TestAPKAssetInstallerRequiresCommonCaller(t *testing.T) {
	const class = "Lexample/app/Loader;"
	const file = "smali/example/app/Loader.smali"
	const manifest = "AndroidManifest.xml"
	result := &types.AnalysisResult{AppPackage: "example.app", CodeRecovery: &types.CodeRecoverySummary{
		HighEntropyAssets: []types.HighEntropyAsset{{Path: "assets/opaque", Size: 20 << 20, SampleBytes: 96 << 10, MinEntropy: 7.99}},
	}, Files: map[string]*types.FileAnalysis{
		manifest: {Matches: []types.Match{{EvidenceType: "permission_declaration", Pattern: "android.permission.REQUEST_INSTALL_PACKAGES"}}},
		file: {SmaliClass: &types.SmaliClass{Name: class, Methods: []types.SmaliMethod{
			{Name: "read", ReturnType: "V", Invokes: []types.Invoke{
				{Class: "Landroid/content/res/AssetManager;", Method: "open"}, {Class: "Ljavax/crypto/Cipher;", Method: "doFinal"},
			}},
			{Name: "install", ReturnType: "V", Invokes: []types.Invoke{
				{Class: "Landroid/content/pm/PackageInstaller;", Method: "createSession"},
				{Class: "Landroid/content/pm/PackageInstaller$Session;", Method: "openWrite"},
				{Class: "Landroid/content/pm/PackageInstaller$Session;", Method: "commit"},
			}},
			{Name: "prepare", ReturnType: "V", Invokes: []types.Invoke{{Class: "Landroid/net/VpnService;", Method: "prepare"}}},
		}}},
	}}
	items := apkAssetEntropyFindings(result)
	if got := encryptedAssetInstallerFinding(result, items); got != nil {
		t.Fatalf("unrelated call sites joined into malware: %+v", got)
	}
	loader := result.Files[file].SmaliClass
	loader.Methods = append(loader.Methods, types.SmaliMethod{Name: "run", ReturnType: "V", Invokes: []types.Invoke{
		{Class: class, Method: "read", ReturnType: "V"}, {Class: class, Method: "install", ReturnType: "V"},
	}})
	if got := encryptedAssetInstallerFinding(result, items); got == nil || got.Kind != finding.KindMalware || got.Severity != "high" {
		t.Fatalf("correlated installer was not scored: %+v", got)
	}
}
