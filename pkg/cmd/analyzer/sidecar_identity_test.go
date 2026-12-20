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
	"mega-analyzer/pkg/internal/manifestaudit"
	"mega-analyzer/pkg/internal/sastrules"
	"mega-analyzer/pkg/internal/trackers"
	"mega-analyzer/pkg/internal/types"
)

func TestSidecarTargetArtifactIdentity(t *testing.T) {
	for _, tc := range []struct{ target, original, pkg, want string }{
		{`C:\Users\private\AppData\Local\Temp\apk_extract_123`, `C:\Users\private\Downloads\sample.apk`, "example.app", "sample.apk"},
		{"/home/private/.cache/apk_extract_123", "", "example.app", "example.app"},
		{`C:\Users\private\Temp\apk_extract_123`, "", "", "APK"},
		{"/home/private/project", "", "", "project"},
	} {
		if got := sidecarTarget(tc.target, tc.original, tc.pkg); got != tc.want {
			t.Errorf("sidecarTarget(%q, %q, %q) = %q, want %q", tc.target, tc.original, tc.pkg, got, tc.want)
		}
	}
}

func TestMediumSidecarsPersistSafeTarget(t *testing.T) {
	target, output := testutil.TempDir(t), testutil.TempDir(t)
	app := NewApp()
	app.opts = &CLIOptions{EnableSBOM: true, EnablePermMap: true, EnableNIAP: true}
	app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
	result := types.NewAnalysisResult(target)
	result.AppPackage = "example.app"
	app.runMediumModules(result, target, output, `C:\Users\private\Downloads\sample.apk`)
	for _, stem := range []string{"sbom", "permission_map", "niap"} {
		body, err := os.ReadFile(filepath.Join(output, "medium", stem+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var rep struct {
			Target string `json:"target"`
		}
		if err := json.Unmarshal(body, &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Target != "sample.apk" {
			t.Errorf("%s leaked target %q", stem, rep.Target)
		}
	}
	for _, file := range []string{"SBOM.md", "PERMISSION_MAP.md", "NIAP.md", "sbom.cdx.json"} {
		body, err := os.ReadFile(filepath.Join(output, "medium", file))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), `C:\Users`) || strings.Contains(string(body), target) {
			t.Errorf("%s leaked target: %s", file, body)
		}
	}
}

func TestMobSFSidecarsPersistSafeTargetOnFreshAndCachedRuns(t *testing.T) {
	for _, cached := range []bool{false, true} {
		name := "fresh"
		if cached {
			name = "cached"
		}
		t.Run(name, func(t *testing.T) {
			target, output := testutil.TempDir(t), testutil.TempDir(t)
			if err := os.WriteFile(filepath.Join(target, "AndroidManifest.xml"), []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example.app"><uses-sdk android:targetSdkVersion="35"/><application/></manifest>`), 0600); err != nil {
				t.Fatal(err)
			}
			cache := &mobSFCache{dir: filepath.Join(output, "cache")}
			if cached {
				for module, rep := range map[string]any{
					"trackers":       &trackers.Report{Target: `C:\Users\private\Temp\apk_extract_old`},
					"sast_rules":     &sastrules.Report{Target: `C:\Users\private\Temp\apk_extract_old`},
					"manifest_audit": &manifestaudit.Report{Target: `C:\Users\private\Temp\apk_extract_old`},
					"apkid":          &apkid.Report{Target: `C:\Users\private\Temp\apk_extract_old`, Summary: "obfuscator: none"},
				} {
					if err := cache.save(module, rep); err != nil {
						t.Fatal(err)
					}
				}
			}
			app := NewApp()
			app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
			app.originalAPKPath = `C:\Users\private\Downloads\sample.apk`
			result := types.NewAnalysisResult(target)
			result.AppPackage = "example.app"
			app.runTrackers(result, target, output, nil, cache)
			app.runSASTRules(result, target, output, nil, cache)
			app.runManifestAudit(result, target, output, cache)
			app.runAPKID(result, target, output, cache, app.originalAPKPath)
			for _, stem := range []string{"trackers", "sast_rules", "manifest_audit", "apkid"} {
				body, err := os.ReadFile(filepath.Join(output, stem+".json"))
				if err != nil {
					t.Fatal(err)
				}
				var report struct {
					Target string `json:"target"`
				}
				if err := json.Unmarshal(body, &report); err != nil {
					t.Fatal(err)
				}
				if report.Target != "sample.apk" {
					t.Errorf("%s leaked target %q", stem, report.Target)
				}
				var envelope mobSFCacheEnvelope
				body, err = os.ReadFile(filepath.Join(cache.dir, stem+".json"))
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(body, &envelope); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(envelope.Payload, &report); err != nil {
					t.Fatal(err)
				}
				if report.Target != "sample.apk" {
					t.Errorf("%s cache leaked target %q", stem, report.Target)
				}
			}
			for _, file := range []string{"TRACKERS.md", "SAST_RULES.md", "MANIFEST_AUDIT.md"} {
				body, err := os.ReadFile(filepath.Join(output, file))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(body), `C:\Users`) || strings.Contains(string(body), target) || !strings.Contains(string(body), "sample.apk") {
					t.Errorf("%s leaked or lost target: %s", file, body)
				}
			}
		})
	}
}

func TestAPKIDBuildContextScopesSignatureAbsence(t *testing.T) {
	result := types.NewAnalysisResult("sample.apk")
	for _, name := range []string{"a", "b", "c"} {
		result.Files[name] = &types.FileAnalysis{IsAppCode: true, ObfuscationDensity: 0.8, SmaliClass: &types.SmaliClass{Name: name}}
	}
	rep := &apkid.Report{PrimaryCompiler: "dx (legacy)"}
	applyAPKIDBuildContext(rep, result)
	if !strings.HasPrefix(rep.Summary, "main engine: high short-name density") || !strings.Contains(rep.Summary, "Known packer/obfuscator signatures: none") || rep.PrimaryCompiler != "dx (legacy)" {
		t.Fatalf("lost structural priority or raw evidence: %+v", rep)
	}
	for _, file := range result.Files {
		file.IsLibrary = true
	}
	applyAPKIDBuildContext(rep, result)
	if rep.BuildContext != "" {
		t.Fatalf("SDK obfuscation attributed to application: %+v", rep)
	}
}
