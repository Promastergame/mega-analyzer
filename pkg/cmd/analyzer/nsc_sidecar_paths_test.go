package main

import (
	"encoding/json"
	"io"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/nsc"
	"mega-analyzer/pkg/internal/types"
)

func TestNSCSidecarKeepsAPKRelativeSource(t *testing.T) {
	for _, useCache := range []bool{false, true} {
		name := "fresh"
		if useCache {
			name = "cached_old_extraction"
		}
		t.Run(name, func(t *testing.T) {
			target, output := testutil.TempDir(t), testutil.TempDir(t)
			policy := filepath.Join(target, "res", "8G.xml")
			if err := os.MkdirAll(filepath.Dir(policy), 0700); err != nil {
				t.Fatal(err)
			}
			const body = `<network-security-config><base-config><trust-anchors><certificates src="user"/></trust-anchors></base-config><domain-config cleartextTrafficPermitted="true"><domain>example.org</domain></domain-config><debug-overrides/></network-security-config>`
			if err := os.WriteFile(policy, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			// A decoded resource path selects the original obfuscated APK entry.
			if err := os.WriteFile(filepath.Join(target, "AndroidManifest.xml"), []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:networkSecurityConfig="res/8G.xml"/></manifest>`), 0600); err != nil {
				t.Fatal(err)
			}
			cache := &mobSFCache{dir: filepath.Join(output, "cache")}
			if useCache {
				rep, err := nsc.AuditBytes("old", []byte(body))
				if err != nil {
					t.Fatal(err)
				}
				rep.Target = `C:\Users\private\AppData\Local\Temp\apk_extract_old`
				rep.Source = rep.Target + `\res\8G.xml`
				if err := cache.save("nsc_audit", rep); err != nil {
					t.Fatal(err)
				}
			}
			app := NewApp()
			app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
			app.originalAPKPath = filepath.Join(testutil.TempDir(t), "sample.apk")
			result := types.NewAnalysisResult(target)
			app.runNSCAudit(result, target, output, cache)
			data, err := os.ReadFile(filepath.Join(output, "nsc_audit.json"))
			if err != nil {
				t.Fatal(err)
			}
			var rep nsc.Report
			if err := json.Unmarshal(data, &rep); err != nil {
				t.Fatal(err)
			}
			if rep.Source != "res/8G.xml" || rep.Target != "sample.apk" {
				t.Fatalf("sidecar persisted extraction paths: target=%q source=%q", rep.Target, rep.Source)
			}
			markdown, err := os.ReadFile(filepath.Join(output, "NSC_AUDIT.md"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(markdown), target) || strings.Contains(string(markdown), "apk_extract_old") || !strings.Contains(string(markdown), "`res/8G.xml`") {
				t.Fatalf("markdown leaked or lost source provenance: %s", markdown)
			}
			if len(result.ArtifactFindings) != 3 {
				t.Fatalf("wanted three NSC issues, got %+v", result.ArtifactFindings)
			}
			for _, finding := range result.ArtifactFindings {
				if !strings.Contains(strings.Join(finding.Stages, "\n"), "target: res/8G.xml") {
					t.Fatalf("artifact kept extraction source: %+v", finding)
				}
			}
		})
	}
}
