package main

import (
	"encoding/json"
	"io"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkid"
	"mega-analyzer/pkg/internal/types"
)

func TestManifestAuditBridgePreservesDistinctComponentNames(t *testing.T) {
	target, output := testutil.TempDir(t), testutil.TempDir(t)
	const manifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.app">
<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
<application android:allowBackup="false">
<service android:name=".AdService" android:exported="true"/>
<service android:name=".UpdateService" android:exported="true"/>
<receiver android:name=".ReceiverA" android:exported="true"/>
<receiver android:name=".ReceiverA" android:exported="true"/>
<receiver android:name=".ReceiverB" android:exported="true"/>
</application></manifest>`
	if err := os.WriteFile(filepath.Join(target, "AndroidManifest.xml"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	app := NewApp()
	app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
	result := types.NewAnalysisResult(target)
	app.runManifestAudit(result, target, output, nil)
	for id, names := range map[string][]string{
		"service_exported_no_permission":  {".AdService", ".UpdateService"},
		"receiver_exported_no_permission": {".ReceiverA", ".ReceiverB"},
	} {
		for _, name := range names {
			count := 0
			for _, item := range result.ArtifactFindings {
				if !strings.HasPrefix(item.Reason, "["+id+"]") || !strings.Contains(item.Reason, name) {
					continue
				}
				count++
				if !strings.Contains(item.Payload, name) {
					t.Errorf("component-specific evidence lost: %+v", item)
				}
			}
			if count != 1 {
				t.Errorf("component %q has %d bridge findings, want exactly one: %+v", name, count, result.ArtifactFindings)
			}
		}
	}
	if deduped := dedupeArtifactFindings(result.ArtifactFindings); len(deduped) != len(result.ArtifactFindings) {
		t.Fatalf("distinct manifest objects collapsed by artifact deduplication: %+v", deduped)
	}
}

func TestAPKIDSidecarSerializesUnmatchedDEXCoverage(t *testing.T) {
	target, output := testutil.TempDir(t), testutil.TempDir(t)
	for _, name := range []string{"classes.dex", "classes2.dex", "classes3.dex"} {
		if err := os.WriteFile(filepath.Join(target, name), []byte("dex\n035\x00"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	app := NewApp()
	app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
	app.runAPKID(types.NewAnalysisResult(target), target, output, nil, "")
	data, err := os.ReadFile(filepath.Join(output, "apkid.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report apkid.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Files) != 3 {
		t.Fatalf("apkid.json omitted unmatched multidex entries: %s", data)
	}
	for _, entry := range report.Files {
		if entry.Kind != "dex" || entry.Status != "scanned" || entry.MatchCount != 0 {
			t.Fatalf("unmatched DEX must be scanned inventory: %+v", entry)
		}
	}
}
