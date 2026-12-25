package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestStageFlowLabelsRecoveredDEXOnceWithoutMergingContainers(t *testing.T) {
	result := types.NewAnalysisResult("sample.apk")
	result.AppPackage = "app.logic.system"
	result.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "apk", SHA256: strings.Repeat("a", 64), Metadata: map[string]string{"source_path": "assets/second.apk"}},
		{Kind: "dex", SHA256: strings.Repeat("b", 64), Metadata: map[string]string{"source_path": "assets/payload (AES-decrypted)#offset=0xc"}},
		{Kind: "dex", SHA256: strings.Repeat("c", 64), Metadata: map[string]string{"source_path": "assets/payload (AES-decrypted)#offset=0x100"}},
	}}
	result.Files["assets/second.apk!/AndroidManifest.xml"] = &types.FileAnalysis{
		XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="app.logic.system"/>`},
	}
	view := buildStaticIntelligence(result, nil)
	var output strings.Builder
	NewHTMLReporter(result).buildStageFlow(&output, view)
	html := output.String()
	if len(view.Stages) != 3 || strings.Count(html, "<li>") != 3 {
		t.Fatalf("distinct recovered containers were lost: stages=%+v html=%s", view.Stages, html)
	}
	if strings.Count(html, ">stage-2<") != 1 || strings.Count(html, ">stage-3<") != 1 {
		t.Fatalf("stage identifiers rendered more than once: %s", html)
	}
	if strings.Count(html, ">app.logic.system<") != 2 ||
		!strings.Contains(html, ">assets/payload (AES-decrypted)<") ||
		!strings.Contains(html, "Recovered dex container; execution unverified") {
		t.Fatalf("stage labels or recovery context lost: %s", html)
	}
}
