package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestLicenseNetworkReferencesDoNotBecomeLegacyDetections(t *testing.T) {
	for _, tc := range []struct {
		path, content string
		want          bool
	}{
		{"res/raw/license.txt", "GNU LGPL http://fsf.org/ http://www.gnu.org/licenses/", false},
		{"META-INF/NOTICE.txt", "Copyright http://legal-documents.org/", false},
		{"smali/app/Info.smali", `const-string v0, "http://www.gnu.org/licenses/gpl.html"`, false},
		{"smali/app/Api.smali", `const-string v0, "http://controller.org/licenses/"`, true},
		{"res/raw/license_config.json", `{"url":"http://controller.org/api"}`, true},
		{"smali/app/Api.smali", `const-string v0, "http://fsf.org.attacker.com/control"`, true},
	} {
		t.Run(tc.path+tc.content, func(t *testing.T) {
			ctx := createDetectorCtx(tc.path, []byte(tc.content), types.FileTypeSmali)
			for _, detector := range []FileDetector{NewEndpointDetector(), NewVulnNetworkDetector()} {
				analysis := &types.FileAnalysis{Path: tc.path}
				detector.Detect(ctx, analysis)
				found := hasMatchCategory(analysis.Matches, types.CategoryNetworkEndpoint) || hasMatchCategory(analysis.Matches, types.CategoryCleartextTraffic)
				if found != tc.want {
					t.Errorf("%s: want network=%t; got %+v", detector.Name(), tc.want, analysis.Matches)
				}
			}
		})
	}
}
