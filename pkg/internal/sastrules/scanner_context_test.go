package sastrules

import (
	"context"
	"errors"
	"testing"

	"mega-analyzer/pkg/internal/scanbus"
)

func TestScanContextReturnsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	engine := NewEngineFromRuleSets([]RuleSet{{Name: "test", Rules: []Rule{{
		ID: "fixture", Title: "fixture", Severity: "high", PatternType: PatRegex, Pattern: "secret",
	}}}})
	if _, err := engine.ScanContext(ctx, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Fatalf("ScanContext error = %v, want context.Canceled", err)
	}
}

func TestScanFilesContextDrainsAndReturnsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	files := make(chan scanbus.File, 1)
	files <- scanbus.File{Path: "classes.dex", Data: []byte("unused")}
	close(files)
	engine := NewEngineFromRuleSets([]RuleSet{{Name: "test", Rules: []Rule{{
		ID: "fixture", Title: "fixture", Severity: "high", PatternType: PatRegex, Pattern: "secret",
	}}}})
	if _, err := engine.ScanFilesContext(ctx, "app.apk", files); !errors.Is(err, context.Canceled) {
		t.Fatalf("ScanFilesContext error = %v, want context.Canceled", err)
	}
}
