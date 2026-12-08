package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestIdentifierEntropyRejectsReadableNumericCamelCase(t *testing.T) {
	for _, name := range []string{"AdvancedTlsX509KeyManager", "AdvancedTlsX509TrustManager", "ForwardingChannelBuilder2", "Http2ClientStreamTransportState", "I18nConversionCategory", "ApplicationLifecycleObserver2", "HTTP2TLSCertificatePEMParser", "SHA256HMACRequestSigner"} {
		if isMachineGeneratedIdentifier(name) {
			t.Errorf("readable identifier was treated as random: %s", name)
		}
	}
	if !isMachineGeneratedIdentifier("Px2cBIQvdBgZJAHLwf3iANaXjC") {
		t.Fatal("random protector identifier lost")
	}
}

func TestIdentifierEntropyHonorsLibraryClassification(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	for _, descriptor := range []string{"Lio/grpc/util/AdvancedTlsX509KeyManager;", "Lio/netty/handler/codec/http2/Http2ClientStreamTransportState;", "Lorg/checkerframework/checker/i18nformatter/qual/I18nConversionCategory;"} {
		r.Files[descriptor] = &types.FileAnalysis{SmaliClass: &types.SmaliClass{Name: descriptor}, IsAppCode: true}
	}
	// Even names that meet the entropy threshold stay out when the scan has
	// identified a relocated/vendored library.
	r.Files["vendor.smali"] = &types.FileAnalysis{IsLibrary: true, IsAppCode: true,
		SmaliClass: &types.SmaliClass{Name: "Lrelocated/Px2cBIQvdBgZJAHLwf3iANaXjC;"}}
	if got := machineGeneratedIdentifierFinding(r); got != nil {
		t.Fatalf("library inventory became an app entropy finding: %+v", got)
	}
}

func TestShortNameClusterExcludesD8R8SyntheticClasses(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	for _, name := range []string{"App$$ExternalSyntheticApiModelOutline0", "FirebaseRepo$CfAckReq$$ExternalSyntheticBackport0"} {
		r.Files[name] = &types.FileAnalysis{IsAppCode: true, ObfuscationDensity: 1,
			SmaliClass: &types.SmaliClass{Name: "Lcom/example/" + name + ";"}}
	}
	if got := shortNameObservations(r); len(got) != 0 {
		t.Fatalf("compiler helpers formed an app obfuscation cluster: %+v", got)
	}
	for _, name := range []string{"RealA", "RealB"} {
		r.Files[name] = &types.FileAnalysis{IsAppCode: true, ObfuscationDensity: .85,
			SmaliClass: &types.SmaliClass{Name: "Lcom/example/" + name + ";"}}
	}
	if got := shortNameObservations(r); len(got) != 1 || len(got[0].Evidence) != 2 {
		t.Fatalf("real measured cluster lost or includes synthetic evidence: %+v", got)
	}
}

func TestPermissionProfileRepeatedDetectionIsIdempotent(t *testing.T) {
	data := permissionLineManifest()
	ctx := createDetectorCtx("AndroidManifest.xml", data, types.FileTypeXML)
	file := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(data)))
	engine := NewPermissionRiskEngine()
	for i := 0; i < 12; i++ {
		engine.Detect(ctx, file)
	}
	count := 0
	for _, match := range file.Matches {
		if match.Metadata["rule_id"] == "manifest.permission_profile.sms_boot_internet" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("repeated manifest passes emitted %d copies", count)
	}
}

func TestArtifactFindingRetainsExactSourceLine(t *testing.T) {
	item := typedFindingFromArtifact(types.ArtifactFinding{Path: "res/values/strings.xml", Line: 76,
		Severity: types.SeverityInfo, Reason: "[secret_firebase_db_url] Firebase database reference (line 76)"})
	if len(item.Locations) != 1 || item.Locations[0].File != "res/values/strings.xml" || item.Locations[0].Line != 76 {
		t.Fatalf("artifact source location was replaced with line 1: %+v", item.Locations)
	}
}
