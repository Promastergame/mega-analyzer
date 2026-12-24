package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/types"
)

func TestCoreRunMetadataMarksPartialAndDoesNotRecordSecrets(t *testing.T) {
	opts := &CLIOptions{Timeout: 42, DecisionAIURL: "http://localhost:9999/private"}
	cfg := &config.Config{Workers: 2, MaxFileSizeMB: 16, LogFile: "private-path.log"}
	result := &types.AnalysisResult{}
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{context.Canceled, "cancelled"}, {context.DeadlineExceeded, "timeout"},
	} {
		run := coreRunMetadata(opts, cfg, result, tc.err)
		if run.Status != "incomplete" || run.StopReason != tc.reason {
			t.Fatalf("partial scan marked complete: %+v", run)
		}
		data, err := json.Marshal(run)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "private") {
			t.Fatalf("run metadata included a private option: %s", data)
		}
		if run.CoreSettings["max_file_size_mb"] != 16 || run.TimeoutSeconds != 42 {
			t.Fatal("effective scan limits were lost")
		}
	}
	result.Coverage.ParseFailed = 1
	if coreRunMetadata(opts, cfg, result, nil).Status != "incomplete" {
		t.Fatal("parser failures marked complete")
	}
}

func TestCoreRunMetadataReportsSlicingTimeBudget(t *testing.T) {
	cfg := &config.Config{}
	result := &types.AnalysisResult{DataFlowStats: types.DataFlowStats{SliceTimeLimitReached: true}}
	run := coreRunMetadata(&CLIOptions{Target: "fixture.apk"}, cfg, result, nil)
	if run.Status != "incomplete" || run.StopReason == "timeout" || run.CoreSettings["data_flow_slice_seconds"] != 15 ||
		len(run.Limitations) != 1 || !strings.Contains(run.Limitations[0], "15-second budget") {
		t.Fatalf("slicing timeout mislabeled as a scan interruption or not reported: %+v", run)
	}
	result.DataFlowStats.SliceTimeLimitPhase = "indexing"
	run = coreRunMetadata(&CLIOptions{Target: "fixture.apk"}, cfg, result, nil)
	if run.Status != "incomplete" || len(run.Limitations) != 1 || !strings.Contains(run.Limitations[0], "during indexing, before sink tracing began") {
		t.Fatalf("pre-trace limitation not attributed to indexing: %+v", run)
	}
}

func TestStandaloneDexReportsMissingManifest(t *testing.T) {
	opts := &CLIOptions{Target: "example.dex"}
	cfg := &config.Config{}
	result := &types.AnalysisResult{}
	run := coreRunMetadata(opts, cfg, result, nil)
	if run.Status != "incomplete" || run.StopReason != "manifest_unavailable" || len(run.Limitations) == 0 {
		t.Fatalf("DEX manifest limitation not reported: %+v", run)
	}
	opts.Target = "example.apk"
	run = coreRunMetadata(opts, cfg, result, nil)
	if run.Status != "complete" || len(run.Limitations) != 0 {
		t.Fatalf("APK incorrectly marked as bare DEX: %+v", run)
	}
}

func TestCoreRunMetadataReportsUnresolvedEmbeddedCode(t *testing.T) {
	result := &types.AnalysisResult{CodeRecovery: &types.CodeRecoverySummary{Status: "incomplete", UnresolvedSources: 2, Budgeted: 1}}
	run := coreRunMetadata(&CLIOptions{Target: "shell.apk"}, &config.Config{}, result, nil)
	if run.Status != "incomplete" || run.StopReason != "embedded_code_unresolved" || len(run.Limitations) != 1 || !strings.Contains(run.Limitations[0], "2 unresolved") {
		t.Fatalf("embedded recovery blind spot marked complete: %+v", run)
	}
	run = coreRunMetadata(&CLIOptions{Target: "shell.apk"}, &config.Config{}, result, context.Canceled)
	if run.StopReason != "cancelled" || len(run.Limitations) != 1 {
		t.Fatalf("recovery metadata lost cancellation reason: %+v", run)
	}
}

func TestCoreRunMetadataReportsAPKResourceExtractionGaps(t *testing.T) {
	result := &types.AnalysisResult{Coverage: types.CoverageStats{SkippedAPKResources: 2}}
	run := coreRunMetadata(&CLIOptions{Target: "example.apk"}, &config.Config{}, result, nil)
	if run.Status != "incomplete" || run.StopReason != "archive_resources_omitted" || len(run.Limitations) != 1 ||
		!strings.Contains(run.Limitations[0], "2 APK resource entries") {
		t.Fatalf("missing APK extraction limitation: %+v", run)
	}
}

func TestCoreRunMetadataReportsOtherAPKExtractionGaps(t *testing.T) {
	result := &types.AnalysisResult{Coverage: types.CoverageStats{SkippedAPKEntries: 3}}
	run := coreRunMetadata(&CLIOptions{Target: "example.apk"}, &config.Config{}, result, nil)
	if run.Status != "incomplete" || run.StopReason != "archive_entries_omitted" || len(run.Limitations) != 1 ||
		!strings.Contains(run.Limitations[0], "3 non-resource APK entries") {
		t.Fatalf("missing non-resource archive limitation: %+v", run)
	}
}
