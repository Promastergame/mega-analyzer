package report

import (
	"testing"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func TestNetworkInventoryRejectsCertificateOIDsAndKeepsEndpoints(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Files["Crypto.smali"] = &types.FileAnalysis{
		RecoveredStrings: []string{"2.5.4.3", "2.5.29.37", "1.3.36.3", "10.0.2.2", "https://2.5.29.37/gate", "1.9.4.1", "2.31.50.67"},
	}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(items) != 4 {
		t.Fatalf("OID noise or real endpoint loss: %+v", items)
	}
	for _, item := range items {
		if item.Value == "2.5.4.3" || item.Value == "1.3.36.3" {
			t.Fatalf("certificate OID became network address: %+v", item)
		}
		if item.Value == "10.0.2.2" && item.Role != networkrefs.LocalEmulatorAddressRole {
			t.Fatalf("emulator host alias lost its local role: %+v", item)
		}
	}
	for _, ioc := range buildStaticIntelligence(r, items).IOCs {
		if ioc.Value == "10.0.2.2" {
			t.Fatal("Android emulator host alias became an external IOC")
		}
	}
}
