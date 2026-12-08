package report

import (
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/types"
)

func TestLicenseNetworkReferencesExcludedFromInventoryAndIOCs(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	for _, row := range []struct{ path, endpoint string }{
		{"res/raw/license.txt", "http://fsf.org/"},
		{"META-INF/NOTICE", "https://legal-documents.org/"},
		{"smali/app/About.smali", "https://www.gnu.org/licenses/gpl.html"},
		{"smali/app/Client.smali", "http://controller.org/api"},
	} {
		r.Files[row.path] = &types.FileAnalysis{Path: row.path, IsAppCode: true,
			NetworkReferences: []types.NetworkReference{{URL: row.endpoint}},
			Matches:           []types.Match{{Category: types.CategoryNetworkEndpoint, File: row.path, Line: 4, Pattern: row.endpoint}},
		}
	}
	b := NewViewBuilder(r, DefaultOptions())
	hosts := b.buildNetworkIndicators()
	if len(hosts) != 1 || hosts[0].Value != "controller.org" {
		t.Fatalf("legal links leaked into network inventory or real endpoint lost: %+v", hosts)
	}
	intel := buildStaticIntelligence(r, hosts)
	exports := intelligenceExports(intel, time.Time{})
	for name, content := range exports {
		if strings.Contains(content, "fsf.org") || strings.Contains(content, "gnu.org") || strings.Contains(content, "legal-documents.org") {
			t.Fatalf("license reference leaked into %s", name)
		}
	}
	if !hasIOC(intel.IOCs, "domain", "controller.org") {
		t.Fatalf("real endpoint was lost: %+v", intel.IOCs)
	}
}

func TestMatchGroupsFoldOnlyIdenticalLegacyURLWitnesses(t *testing.T) {
	const path = "smali/app/Client.smali"
	const endpoint = "http://controller.org/api"
	clear := types.Match{Category: types.CategoryCleartextTraffic, File: path, Line: 4, Pattern: endpoint}
	server := clear
	server.Category = types.CategoryNetworkEndpoint
	otherLine := clear
	otherLine.Line = 5
	otherURL := server
	otherURL.Pattern += "/other"
	policy := clear
	policy.Metadata = map[string]string{"rule_id": "android.network_security.cleartext_permitted"}
	file := &types.FileAnalysis{Path: path, IsAppCode: true, Matches: []types.Match{clear, server, otherLine, otherURL, policy}}
	displayed := displayNetworkMatches(file)
	if len(displayed) != 4 || displayed[0].Category != types.CategoryNetworkEndpoint || len(file.Matches) != 5 {
		t.Fatalf("incorrect URL witness grouping or mutated source matches: %+v", displayed)
	}
	r := types.NewAnalysisResult("fixture.apk")
	r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true, Matches: []types.Match{clear, server}}
	b := NewViewBuilder(r, DefaultOptions())
	if views := b.buildHTMLMatches(DefaultHTMLOptions()); len(views) != 1 {
		t.Fatalf("duplicate URL snippets remain: %+v", views)
	}
	group := b.buildDetectionGroup("fixture", "", []types.Category{types.CategoryNetworkEndpoint, types.CategoryCleartextTraffic})
	if group.Count != 1 || len(group.Items) != 1 {
		t.Fatalf("duplicate URL Match group rows remain: %+v", group)
	}
}
