package pipeline

import (
	"reflect"
	"runtime"
	"testing"

	"mega-analyzer/pkg/internal/config"
)

func TestFileScopedWorkerCount(t *testing.T) {
	previous := runtime.GOMAXPROCS(4)
	defer runtime.GOMAXPROCS(previous)
	for _, tc := range []struct{ workers, files, want int }{
		{1, 100, 1}, {2, 100, 2}, {32, 100, 4}, {32, 2, 2}, {2, 0, 0},
	} {
		p := &Pipeline{config: &config.Config{Workers: tc.workers}}
		if got := p.fileScopedWorkerCount(tc.files); got != tc.want {
			t.Errorf("workers=%d files=%d: got %d, want %d", tc.workers, tc.files, got, tc.want)
		}
	}
	runtime.GOMAXPROCS(1)
	p := &Pipeline{config: &config.Config{Workers: 32}}
	if got := p.fileScopedWorkerCount(100); got != 1 {
		t.Fatalf("GOMAXPROCS=1: got %d workers", got)
	}
}

func TestFileScopedCombosPreserveFullResultsAcrossWorkerBudgets(t *testing.T) {
	previous := runtime.GOMAXPROCS(4)
	defer runtime.GOMAXPROCS(previous)
	p := comboTestPipeline(t)
	p.config = &config.Config{Workers: 1}
	want := p.evaluateFileScopedCombos(nil)
	for _, workers := range []int{2, 4, 32} {
		p.config.Workers = workers
		if got := p.evaluateFileScopedCombos(nil); !reflect.DeepEqual(got, want) {
			t.Fatalf("workers=%d changed ordered rule results, severity or evidence:\nwant %#v\ngot %#v", workers, want, got)
		}
	}
}
