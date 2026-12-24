package apkid

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMultidexCoverageIncludesDEXWithoutSignatures(t *testing.T) {
	members := map[string][]byte{
		"classes.dex":  []byte("dex\n035\x00 emitter: com.android.tools.r8"),
		"classes2.dex": []byte("dex\n035\x00"), // scanned successfully, no signature
		"classes3.dex": []byte("dex\n035\x00 emitter: com.android.tools.r8"),
		"classes4.dex": []byte("dex\n035\x00 emitter: com.android.tools.r8"),
		"classes5.dex": []byte("dex\n035\x00 emitter: com.android.tools.r8"),
	}
	for _, mode := range []string{"archive", "directory", "nested"} {
		t.Run(mode, func(t *testing.T) {
			target, prefix := "", ""
			switch mode {
			case "archive":
				target = writeFakeAPK(t, members)
			case "directory":
				target = t.TempDir()
				for name, payload := range members {
					if err := os.WriteFile(filepath.Join(target, name), payload, 0600); err != nil {
						t.Fatal(err)
					}
				}
			case "nested":
				nested, err := os.ReadFile(writeFakeAPK(t, members))
				if err != nil {
					t.Fatal(err)
				}
				target = writeFakeAPK(t, map[string][]byte{"splits/base.apk": nested})
				prefix = "splits/base.apk!"
			}
			rep, err := Scan(target)
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(rep)
			if err != nil {
				t.Fatal(err)
			}
			var serialized Report
			if err := json.Unmarshal(data, &serialized); err != nil {
				t.Fatal(err)
			}
			for name, payload := range members {
				coverage := coverageFor(t, &serialized, prefix+name)
				if coverage.Kind != "dex" || coverage.Status != "scanned" || coverage.Bytes != int64(len(payload)) {
					t.Errorf("incorrect DEX coverage: %+v", coverage)
				}
				if name == "classes2.dex" && coverage.MatchCount != 0 {
					t.Errorf("clean DEX must have coverage without invented signatures: %+v", coverage)
				}
				if name != "classes2.dex" && coverage.MatchCount == 0 {
					t.Errorf("positive control lost its compiler match: %+v", coverage)
				}
			}
		})
	}
}

func TestClasses2DEXSignaturesRetainEntryAttribution(t *testing.T) {
	rep, err := Scan(writeFakeAPK(t, map[string][]byte{
		"classes.dex":  []byte("dex\n035\x00"),
		"classes2.dex": []byte("dex\n035\x00 emitter: com.android.tools.r8"),
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range rep.Matches {
		if match.ID == "compiler.d8_r8" && match.File == "classes2.dex" {
			return
		}
	}
	t.Fatalf("classes2.dex compiler fingerprint was skipped or misattributed: %+v", rep.Matches)
}

func TestDEXCoverageDistinguishesSkippedFromUnmatched(t *testing.T) {
	members := map[string][]byte{
		"classes.dex":  []byte("dex\n035\x00"),
		"classes2.dex": bytes.Repeat([]byte("x"), 128),
	}
	for _, mode := range []string{"archive", "directory"} {
		t.Run(mode, func(t *testing.T) {
			target := writeFakeAPK(t, members)
			if mode == "directory" {
				target = t.TempDir()
				for name, data := range members {
					if err := os.WriteFile(filepath.Join(target, name), data, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			rep, err := ScanWithContext(context.Background(), target, ScanOptions{MaxFileBytes: 64})
			if err != nil {
				t.Fatal(err)
			}
			skipped := coverageFor(t, rep, "classes2.dex")
			if skipped.Kind != "dex" || skipped.Status != "skipped" || skipped.Reason == "" || skipped.Bytes != 128 {
				t.Fatalf("skipped DEX is indistinguishable from clean/absent: %+v", skipped)
			}
			if coverageFor(t, rep, "classes.dex").Status != "scanned" || rep.Stats.FilesSkipped != 1 {
				t.Fatalf("incorrect scan coverage: files=%+v stats=%+v", rep.Files, rep.Stats)
			}
		})
	}
}

func coverageFor(t *testing.T, rep *Report, name string) FileCoverage {
	t.Helper()
	var found *FileCoverage
	for i := range rep.Files {
		if rep.Files[i].File != name {
			continue
		}
		if found != nil {
			t.Fatalf("duplicate coverage for %q", name)
		}
		found = &rep.Files[i]
	}
	if found == nil {
		t.Fatalf("missing file coverage for %q: %+v", name, rep.Files)
	}
	return *found
}
