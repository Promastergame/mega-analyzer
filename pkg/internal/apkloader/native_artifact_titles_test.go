package apkloader

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestNativeExtractionKeepsCardHeadingSeparateFromDescription(t *testing.T) {
	data, _ := nativeAuditELF(t, nativeAuditAlphabet(8192))
	target := filepath.Join(t.TempDir(), "libmeasurement.so")
	if err := os.WriteFile(target, data, 0600); err != nil {
		t.Fatal(err)
	}
	extractor := NewExtractor()
	extractor.analyzeNativeSo(target)
	for _, artifact := range extractor.Findings {
		if !slices.Contains(artifact.Stages, "native-id: elf-section-entropy-measurement") {
			continue
		}
		if artifact.Title != "ELF section entropy measurement" || !strings.HasPrefix(artifact.Description, "A section region has high Shannon entropy.") {
			t.Fatalf("native heading/description were folded into Reason: %+v", artifact)
		}
		if strings.Contains(artifact.Title, "Evidence:") || !strings.Contains(artifact.Reason, "peak_window_entropy=") {
			t.Fatalf("native heading contains diagnostics or measurements were lost: %+v", artifact)
		}
		return
	}
	t.Fatal("fixture produced no entropy measurement artifact")
}
