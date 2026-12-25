package report

import (
	"mega-analyzer/pkg/internal/decisionai"
	"testing"
)

func TestSkinAndBloodAreCombined(t *testing.T) {
	cases := []struct {
		image  ImageArtifact
		hidden bool
	}{
		{ImageArtifact{SensitiveLabel: "possible sensitive content", Preview: &decisionai.ImagePreview{Status: "checked"}}, true},
		{ImageArtifact{Preview: &decisionai.ImagePreview{Status: "checked", Blur: true}}, true},
		{ImageArtifact{Preview: &decisionai.ImagePreview{Status: "not_checked"}}, true},
		{ImageArtifact{Preview: &decisionai.ImagePreview{Status: "checked"}}, false},
	}
	for _, c := range cases {
		if got := c.image.HidePreview(); got != c.hidden {
			t.Errorf("%+v: got %v", c.image, got)
		}
	}
}
