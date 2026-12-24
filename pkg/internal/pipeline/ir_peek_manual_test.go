package pipeline

import (
	"context"
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
)

// TestIRPeekManual dumps in-memory class IR for a real DEX when
// MEGA_IR_PEEK=<dex path> is set. Manual probe only; skipped by default so
// CI stays hermetic.
func TestIRPeekManual(t *testing.T) {
	path := os.Getenv("MEGA_IR_PEEK")
	if path == "" {
		t.Skip("MEGA_IR_PEEK not set")
	}
	want := os.Getenv("MEGA_IR_PEEK_CLASS")
	err := apkloader.WalkDEXClassIRBytes(context.Background(), mustRead(t, path), func(className, ir string) error {
		if want != "" && !strings.Contains(className, want) {
			return nil
		}
		lines := strings.Split(ir, "\n")
		t.Logf("=== %s (%d lines) ===", className, len(lines))
		for i, l := range lines {
			if i > 500 {
				break
			}
			t.Log(l)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
