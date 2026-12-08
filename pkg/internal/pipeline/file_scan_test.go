package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

type testFileExecutor struct {
	worker *FileScanWorker
	fail   bool
	// Simulate the old helper transport, which could return only Matches
	// after silently discarding Android payment source facts.
	emptyAndroidSurface bool
}

func (e *testFileExecutor) Start(ctx context.Context, task FileScanTask, content []byte) fileScanFuture {
	result := make(chan struct {
		value FileScanResult
		err   error
	}, 1)
	go func() {
		value, err := e.worker.Scan(ctx, task, content)
		if e.emptyAndroidSurface && err == nil {
			value.Detectors["vuln_android_surface"] = FileDetectorResult{}
		}
		// Exercise the actual JSON wire format used between browser runtimes.
		if err == nil {
			var encoded []byte
			encoded, err = json.Marshal(value)
			if err == nil {
				err = json.Unmarshal(encoded, &value)
			}
		}
		result <- struct {
			value FileScanResult
			err   error
		}{value, err}
	}()
	return func(context.Context) (FileScanResult, error) {
		reply := <-result
		if e.fail {
			return FileScanResult{}, errors.New("test helper failure")
		}
		return reply.value, reply.err
	}
}

func TestIndependentFileScanningRetainsPaymentSourceFactsLocally(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, html := range map[string]string{
		"pin.html":    "<div onclick=\"enterNumber(1)\">1</div><script>" + paymentPINCollector + "</script>",
		"method.html": `<input name="cardnumber"><input name="cvv"><script>Android.submit()</script>`,
	} {
		if err := os.WriteFile(filepath.Join(root, "assets", name), []byte(html), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := leanPipelineConfig(t)
	cfg.FPFilter.Enabled = true
	worker, err := NewFileScanWorker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.fileExecutor = &testFileExecutor{worker: worker, emptyAndroidSurface: true}
	r, err := p.Run(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	var pin, form bool
	for _, file := range r.Files {
		pin = pin || len(file.AndroidPaymentSubmissions) == 1
		form = form || file.AndroidPaymentForm != nil
	}
	if !pin || !form {
		t.Fatalf("helper's empty Matches discarded coordinator source facts: PIN=%v form=%v", pin, form)
	}
	byRule := map[string]finding.Finding{}
	for _, item := range r.Findings {
		byRule[item.RuleID] = item
	}
	if item := byRule[paymentPINSubmissionRule]; item.Severity != "high" || item.Kind != finding.KindVulnerability || len(item.Evidence) != 4 {
		t.Fatalf("helper path lost linked PIN/body typed finding: %+v", item)
	}
	if item := byRule["android.asset.payment_form_native_bridge"]; item.Severity != "info" || item.Kind != finding.KindInventory {
		t.Fatalf("helper path lost bounded form/bridge observation: %+v", item)
	}
}
func (*testFileExecutor) Yield() {}

func TestIndependentFileScanningPreservesCoordinatorResults(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.EnableCallGraph = true
	cfg.EnableDataFlow = true
	cfg.EnableDeobfuscation = true
	cfg.EnableContentCache = false
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var helperConfig config.Config
	if err := json.Unmarshal(encoded, &helperConfig); err != nil {
		t.Fatal(err)
	}
	worker, err := NewFileScanWorker(&helperConfig)
	if err != nil {
		t.Fatal(err)
	}
	samples := []struct {
		path string
		kind types.FileType
		body string
	}{
		{"smali/example/App.smali", types.FileTypeSmali, ".class public Lexample/App;\n.super Ljava/lang/Object;\n.method public static checkLicense()Z\n.registers 1\nconst-string v0, \"https://4pda.to/forum\"\nconst/4 v0, 0x1\nreturn v0\n.end method\n"},
		{"AndroidManifest.xml", types.FileTypeXML, `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example.app"><uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/><application android:usesCleartextTraffic="true"/></manifest>`},
		{"assets/settings.json", types.FileTypeJSON, `{"download":"https://4pda.to/","encoded":"aHR0cHM6Ly80cGRhLnRvL2ZvcnVt"}`},
	}
	for _, sample := range samples {
		for _, fail := range []bool{false, true} {
			local, err := NewPipeline(cfg)
			if err != nil {
				t.Fatal(err)
			}
			local.resetRunState("test")
			remote, err := NewPipeline(cfg)
			if err != nil {
				t.Fatal(err)
			}
			remote.resetRunState("test")
			remote.fileExecutor = &testFileExecutor{worker: worker, fail: fail}
			job := FileJob{Path: sample.path, RelPath: sample.path, Type: sample.kind, Size: int64(len(sample.body)), ForceAppCode: true}
			want := local.processContent(context.Background(), job, []byte(sample.body))
			got := remote.processContent(context.Background(), job, []byte(sample.body))
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("helper changed file analysis for %s (fallback=%v)", sample.path, fail)
			}
			if len(got.Matches) == 0 {
				t.Fatalf("fixture produced no evidence: %s", sample.path)
			}
		}
	}
}
