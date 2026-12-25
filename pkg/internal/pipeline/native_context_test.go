package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestNativeBrandKeywordsDoNotImplyWalletTargeting(t *testing.T) {
	for _, value := range []string{"Java_com_example_MetaMask_utils_RealityTransport_nativeConnect", "metamask.io", "io.metamask"} {
		ctx := newTestContext("lib/arm64-v8a/libreality_transport.so", []byte("\x7fELF\x00"+value+"\x00"), types.FileTypeNative)
		file := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(ctx.Content)))
		if !strings.HasPrefix(value, "Java_") {
			file.Matches = append(file.Matches, types.Match{Metadata: map[string]string{"rule_id": "native.brand_reference"}, Evidence: []finding.Evidence{{Snippet: value}}})
		}
		before := len(file.Matches)
		NewCryptoDetector().Detect(ctx, file)
		if len(file.Matches) != before {
			t.Fatalf("native namespace/domain supplied generic crypto targeting signal: %+v", file.Matches)
		}
	}
	// Actual Java code continues to receive the existing crypto vocabulary pass.
	ctx := newTestContext("smali/Wallet.smali", []byte(`const-string v0, "io.metamask"`), types.FileTypeSmali)
	file := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(ctx.Content)))
	NewCryptoDetector().Detect(ctx, file)
	if len(file.Matches) != 1 || file.Matches[0].Category != types.CategoryCrypto {
		t.Fatal("non-native cryptocurrency reference detection regressed")
	}
}

func TestNativeCryptoContextDoesNotDisableOtherFormatsOrEvidence(t *testing.T) {
	for _, prefix := range []string{"MZ\x00", "\xcf\xfa\xed\xfe\x00", "\x7fELF\x00"} {
		ctx := newTestContext("native-binary", []byte(prefix+"wallet_address\x00miningpool\x00Java_com_example_MetaMask_Native_connect\x00"), types.FileTypeNative)
		file := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(ctx.Content)))
		NewCryptoDetector().Detect(ctx, file)
		if len(file.Matches) != 2 {
			t.Fatalf("other native cryptocurrency signals disappeared: %+v", file.Matches)
		}
		for _, match := range file.Matches {
			if strings.Contains(strings.ToLower(match.Text), "metamask") {
				t.Fatal("JNI project brand still supplied generic cryptocurrency signal")
			}
		}
	}
}

func TestNativeJNIMismatchIsAttributionWithCompleteExport(t *testing.T) {
	data := keyGetterELFFixture()
	file := &types.FileAnalysis{Path: "lib/x86_64/libfixture.so", Type: types.FileTypeNative}
	inspectNativeContext(data, file)
	result := types.NewAnalysisResult("")
	result.AppPackage = "com.renamed.app"
	result.Files[file.Path] = file
	items := nativeJNIPackageMismatchFindings(result)
	if len(items) != 1 || items[0].RuleID != "native.jni_package_mismatch" || items[0].Severity != "info" || items[0].Kind != finding.KindInventory {
		t.Fatalf("namespace mismatch was not retained as attribution: %+v", items)
	}
	found := false
	for _, evidence := range items[0].Evidence {
		found = found || evidence.Snippet == "Java_test_Loader_getSecretKey" && strings.Contains(evidence.Description, ".dynstr")
	}
	if !found || !strings.Contains(items[0].Description, "Prebuilt libraries") {
		t.Fatal("full export evidence or third-party namespace caveat missing")
	}
	result.Findings = items
	if score := rating.ComputeResultProfile(result).OverallScore; score != 0 {
		t.Fatalf("third-party JNI namespace observation adds risk: %v", score)
	}
	result.AppPackage = "test"
	if items := nativeJNIPackageMismatchFindings(result); len(items) != 0 {
		t.Fatal("matching package namespace reported as mismatch")
	}
}
