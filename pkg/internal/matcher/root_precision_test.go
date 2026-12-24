package matcher

import (
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/types"
)

func TestXMLRootElementIsNotAndroidRootDetection(t *testing.T) {
	m, err := NewMatcher(config.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		content string
		want    bool
	}{
		{".field private hasRootElement:Z\niput-boolean v0, p0, Lcom/thoughtworks/xstream/io/xml/DomWriter;->hasRootElement:Z", false},
		{"invoke-virtual {v0}, Lapp/RootChecker;->hasRoot()Z", true},
	} {
		found := false
		for _, hit := range m.MatchContent(tc.content, "fixture.smali") {
			found = found || hit.Category == types.CategoryRootDetection
		}
		if found != tc.want {
			t.Errorf("root detection=%v, want %v for %s", found, tc.want, tc.content)
		}
	}
}
