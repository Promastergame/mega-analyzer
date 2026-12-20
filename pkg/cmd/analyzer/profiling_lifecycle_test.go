package main

import (
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A subprocess isolates the process-global CPU profiler and logger from other
// App tests. Ordering proves reporting is inside the profiling lifetime.
func TestAppRunProfilingCoversReports(t *testing.T) {
	if os.Getenv("MEGA_PROFILE_HELPER") == "1" {
		args := []string{"-t", os.Getenv("MEGA_PROFILE_INPUT"), "-o", os.Getenv("MEGA_PROFILE_OUTPUT"),
			"-profile", "quick", "-no-profile", "-no-color", "-no-tui", "-skip-gnn", "-report", "all",
			"-json-export=compact",
			"-pprof", "127.0.0.1:0", "-cpu-profile", os.Getenv("MEGA_PROFILE_CPU"), "-mem-profile", os.Getenv("MEGA_PROFILE_HEAP")}
		if os.Getenv("MEGA_PROFILE_CLEAN") == "1" {
			args = append(args, "-clean-output")
		}
		err := NewApp().Run(args)
		if (err != nil) != (os.Getenv("MEGA_PROFILE_EXPECT_ERROR") == "1") {
			t.Fatalf("unexpected analysis error: %v", err)
		}
		return
	}
	for _, tc := range []struct {
		name        string
		fail, clean bool
	}{
		{"reports", false, false}, {"clean_reports", false, true}, {"preparation_error", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fail := tc.fail
			root, out := testutil.TempDir(t), filepath.Join(testutil.TempDir(t), "new-output")
			input := root
			if fail {
				input = filepath.Join(root, "missing.apk")
			} else if err := os.WriteFile(filepath.Join(root, "AndroidManifest.xml"), []byte(`<manifest package="example.profile"><application android:debuggable="true" xmlns:android="http://schemas.android.com/apk/res/android"/></manifest>`), 0600); err != nil {
				t.Fatal(err)
			}
			cpu, heap := filepath.Join(out, "cpu.pprof"), filepath.Join(out, "heap.pprof")
			cmd := exec.Command(os.Args[0], "-test.run=^TestAppRunProfilingCoversReports$")
			cmd.Env = append(os.Environ(), "MEGA_PROFILE_HELPER=1", "MEGA_PROFILE_INPUT="+input, "MEGA_PROFILE_OUTPUT="+out, "MEGA_PROFILE_CPU="+cpu, "MEGA_PROFILE_HEAP="+heap)
			if fail {
				cmd.Env = append(cmd.Env, "MEGA_PROFILE_EXPECT_ERROR=1")
			}
			if tc.clean {
				cmd.Env = append(cmd.Env, "MEGA_PROFILE_CLEAN=1")
			}
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("profiled subprocess: %v\n%s", err, output)
			}
			log := string(output)
			start, stop, memory := strings.Index(log, "CPU profiling started:"), strings.Index(log, "CPU profiling stopped"), strings.Index(log, "Heap profile written:")
			if start < 0 || stop <= start || memory <= stop {
				t.Fatalf("profiling did not finish cleanly:\n%s", log)
			}
			if !fail {
				analysis, reports := strings.Index(log, "Starting analysis..."), strings.Index(log, "Generating reports...")
				if analysis <= start || reports <= analysis || stop <= reports {
					t.Fatalf("preparation/analysis/reporting escaped the profile:\n%s", log)
				}
				for _, file := range []string{"analysis.json", "REPORT.html", "REPORT.md"} {
					if _, err := os.Stat(filepath.Join(out, file)); err != nil {
						t.Fatal(err)
					}
				}
			}
			for _, path := range []string{cpu, heap} {
				if stat, err := os.Stat(path); err != nil || stat.Size() == 0 {
					t.Fatalf("missing/empty profile %s: %v", path, err)
				}
			}
		})
	}
}
