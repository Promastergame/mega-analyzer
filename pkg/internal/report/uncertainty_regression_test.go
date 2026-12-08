package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestGNNUncalibratedScoresDoNotImplySafety(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.GNNDiagnostics = &types.GNNDiagnostics{MethodsInferred: 1389, AcceptedFindings: 0}
	var out strings.Builder
	russianReporter(r).buildGNNDiagnosticsSection(&out)
	if !strings.Contains(out.String(), "Ноль принятых находок модели не подтверждает отсутствие уязвимостей") {
		t.Fatal("uncalibrated zero findings lost their limitation")
	}
}

func TestSignerCNIsNotPublisherAuthentication(t *testing.T) {
	var out strings.Builder
	r := types.NewAnalysisResult("sample.apk")
	russianReporter(r).buildAPKSigning(&out, &types.APKSigningInfo{Certificates: []types.APKCertificate{{Subject: "CN=Wikimedia Foundation", Verified: true}}})
	if !strings.Contains(out.String(), "CN=Wikimedia Foundation") || !strings.Contains(out.String(), "с доверенным эталоном") {
		t.Fatal("self-asserted certificate identity was not distinguished from a trusted reference")
	}
}
