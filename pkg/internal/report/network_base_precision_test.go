package report

import (
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func TestBareVersionAddressesStayOutOfIOCExports(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	p := "recovered_code/hash.dex#code/app/Browser.smali"
	f := &types.FileAnalysis{Path: p, IsAppCode: true}
	for _, value := range []string{"113.0.0.0", "120.0.0.0", "121.0.0.0"} {
		f.NetworkReferences = append(f.NetworkReferences, types.NetworkReference{URL: value})
	}
	r.Files[p] = f
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	intel := buildStaticIntelligence(r, items)
	if len(items) != 3 || len(intel.IOCs) != 0 || len(intel.References) != 3 {
		t.Fatalf("version constants leaked into IOC: items=%+v intel=%+v", items, intel)
	}
	for _, item := range items {
		if item.Role != networkrefs.NetworkBaseReferenceRole || !item.Recovered {
			t.Fatalf("lost contextual recovered attribution: %+v", item)
		}
	}
	for name, data := range intelligenceExports(intel, time.Time{}) {
		// IOC.json deliberately retains Context references separately from
		// the actionable iocs array checked above. Blocking exports do not.
		if name == "IOC.json" {
			continue
		}
		for _, value := range []string{"113.0.0.0", "120.0.0.0", "121.0.0.0"} {
			if strings.Contains(data, value) {
				t.Errorf("%s leaked version-shaped address %s", name, value)
			}
		}
	}
}

func TestVersionAddressContextDoesNotHideExplicitEndpoint(t *testing.T) {
	for _, endpoint := range []string{"https://113.0.0.0/", "113.0.0.0:443"} {
		for _, reverse := range []bool{false, true} {
			r := types.NewAnalysisResult("fixture.apk")
			refs := []types.NetworkReference{{URL: "113.0.0.0"}, {URL: endpoint}}
			if reverse {
				refs[0], refs[1] = refs[1], refs[0]
			}
			r.Files["Client.smali"] = &types.FileAnalysis{Path: "Client.smali", IsAppCode: true, NetworkReferences: refs}
			intel := buildStaticIntelligence(r, NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators())
			if !hasIOC(intel.IOCs, "ip_address", "113.0.0.0") {
				t.Fatalf("explicit endpoint suppressed reverse=%v: %+v", reverse, intel)
			}
		}
	}
}

func TestLiteralHostPortValidatesAddressAndPort(t *testing.T) {
	for _, value := range []string{"113.0.0.0:443", "controller.example.org:8443", "[2001:db8::1]:8080"} {
		if !literalHostPort(value) {
			t.Errorf("valid endpoint rejected: %s", value)
		}
	}
	for _, value := range []string{"113.0.0.0:0", "113.0.0.0:65536", "113.0.0.0:abc", "controller.example.org:", "name@controller.example.org:443", "2001:db8::1:8080", "not an address:443"} {
		if literalHostPort(value) {
			t.Errorf("invalid endpoint accepted: %s", value)
		}
	}
}
