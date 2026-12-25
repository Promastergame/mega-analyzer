package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestNestedAPKStageKeepsPackageSignatureAndOuterRelationship(t *testing.T) {
	r := types.NewAnalysisResult("outer.apk")
	r.AppPackage = "com.google.installer"
	r.Run = &types.RunMetadata{APKSigning: &types.APKSigningInfo{Unsigned: true}}
	r.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "apk", SHA256: "inner", Metadata: map[string]string{"source_path": "assets/base.apk"}, APKSigning: &types.APKSigningInfo{Certificates: []types.APKCertificate{{SHA256: "signed-inner", Verified: true}}}},
	}}
	r.Files["assets/base.apk!/assets/earlier.apk!/AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="wrong.descendant"/>`}}
	r.Files["assets/base.apk!/AndroidManifest.xml"] = &types.FileAnalysis{XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="dApp.binance.Trading.Signals"/>`}}
	v := buildStaticIntelligence(r, nil)
	if len(v.Stages) != 2 || v.Stages[0].Package != r.AppPackage || !v.Stages[0].APKSigning.Unsigned || v.Stages[1].Package != "dApp.binance.Trading.Signals" || v.Stages[1].Parent != "outer" || v.Stages[1].Source != "assets/base.apk" || v.Stages[1].APKSigning.Certificates[0].SHA256 != "signed-inner" {
		t.Fatalf("outer and nested stages merged: %+v", v.Stages)
	}
	var nestedSigner bool
	for _, ioc := range v.IOCs {
		if ioc.Type == "certificate-sha256" {
			nestedSigner = true
			if ioc.Stage != v.Stages[1].ID || ioc.Source != "assets/base.apk!/APK signing certificate" {
				t.Fatalf("signer IOC borrowed by outer: %+v", ioc)
			}
		}
	}
	if !nestedSigner {
		t.Fatal("nested signer IOC missing")
	}
	var out strings.Builder
	reporter := russianReporter(r)
	reporter.mdOpts.Language = Language("en")
	reporter.buildAPKSigning(&out, r.Run.APKSigning)
	if !strings.Contains(out.String(), "Unsigned APK") {
		t.Fatalf("unsigned status omitted from report: %s", out.String())
	}
	out.Reset()
	reporter.buildStageFlow(&out, v)
	for _, want := range []string{"com.google.installer", "dApp.binance.Trading.Signals", "assets/base.apk", "Unsigned APK", "signed-inner"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("stage signing/identity %q omitted: %s", want, out.String())
		}
	}
}
