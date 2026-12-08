package sbom

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func writeMetadataFixture(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestVersionMetadataKeepsMavenVersionsAndGradleMarker(t *testing.T) {
	for _, value := range []string{
		"1.0.0-alpha.1+build.7", "2026.12.08-SNAPSHOT", "v1.2.3", "LATEST", "RELEASE",
		"${project.version}", "${revision}${changelist}", "[1.0,2.0)", "[1.0, 2.0)", "(,1.0],[1.2,)",
		"1" + strings.Repeat("a", maxVersionBytes-1),
	} {
		got, ok := metadataVersion(value)
		if !ok || got != value {
			t.Errorf("legitimate version lost: %q -> %q, %v", value, got, ok)
		}
		dep, ok := dependencyProperties("pom.properties", "# UTF-8 comment: dépendance\ngroupId=com.example\nartifactId=example\nversion="+value+"\n")
		if !ok || dep.Version != value {
			t.Errorf("Maven version was not preserved: %q: %+v", value, dep)
		}
	}
	for _, value := range []string{"task-generated-v1", "task ':arch:core:core-runtime:writeVersionFile' property 'version'"} {
		if got, ok := metadataVersion(value); !ok || got != "dynamic" {
			t.Errorf("Gradle marker not normalized: %q -> %q, %v", value, got, ok)
		}
	}
}

func TestCoordinateSchemaBounds(t *testing.T) {
	for _, value := range []string{"com.example-sdk", "Library_123", strings.Repeat("a", maxCoordinateBytes)} {
		if !metadataCoordinate(value) {
			t.Errorf("valid coordinate rejected: %q", value)
		}
	}
	for _, value := range []string{"", strings.Repeat("a", maxCoordinateBytes+1), "bad/name", "bad:name", "bad name", "пакет", "bad\x00name"} {
		if metadataCoordinate(value) {
			t.Errorf("invalid coordinate accepted: %q", value)
		}
	}
}

func TestInvalidDependencyMetadataCannotBecomeComponents(t *testing.T) {
	dir := t.TempDir()
	bad := map[string]string{
		"binary.version":                           "\xff\x00\x01" + strings.Repeat("payload", 500),
		"has-nul.version":                          "1.0.0\x00payload",
		"control.version":                          "1.0.0\x7f",
		"nonprintable.version":                     "1.0.0\u200b",
		"multiline.version":                        "1.0\npayload",
		"empty.version":                            "\r\n\t",
		"task-binary.version":                      "task\x00payload",
		"task-long.version":                        "task" + strings.Repeat("a", maxVersionBytes),
		"large.version":                            strings.Repeat("1", maxMarkerMetadataBytes+1),
		"long-version.version":                     strings.Repeat("1", maxVersionBytes+1),
		"META-INF/maven/bad/pom.properties":        "groupId=com.example\nartifactId=valid\nversion=1.0\x00payload",
		"META-INF/maven/large/pom.properties":      strings.Repeat("# comment\n", 500) + "groupId=com.example\nartifactId=valid\nversion=1",
		"META-INF/maven/group/pom.properties":      "groupId=com.example/invalid\nartifactId=valid\nversion=1",
		"META-INF/maven/artifact/pom.properties":   "groupId=com.example\nartifactId=<script>\nversion=1",
		"META-INF/maven/no-group/pom.properties":   "artifactId=valid\nversion=1",
		"META-INF/maven/long-group/pom.properties": "groupId=" + strings.Repeat("g", maxCoordinateBytes+1) + "\nartifactId=valid\nversion=1",
		"firebase-binary.properties":               "client=firebase-binary\nversion=1\x1bpayload",
	}
	for name, body := range bad {
		writeMetadataFixture(t, dir, name, body)
		isolated := t.TempDir()
		writeMetadataFixture(t, isolated, name, body)
		one, err := Extract(isolated)
		if err != nil || one.Count != 0 || one.RejectedMetadata != 1 {
			t.Errorf("invalid metadata not rejected: %s: count=%d rejected=%d (%v)", name, one.Count, one.RejectedMetadata, err)
		}
	}
	writeMetadataFixture(t, dir, "META-INF/com.example_real.version", "1.0.0-rc.1\n")
	// Ordinary app configuration has no supported dependency identity and
	// must not be misrepresented as spoofed dependency metadata.
	writeMetadataFixture(t, dir, "application.properties", "version=1.0\nname=ordinary-app")
	r, err := Extract(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r.Count != 1 || r.Deps[0].Name != "real" || r.RejectedMetadata != len(bad) || !r.Incomplete {
		t.Fatalf("bad metadata affected inventory: deps=%d rejected=%d incomplete=%v", r.Count, r.RejectedMetadata, r.Incomplete)
	}
	if len(r.Warnings) != 0 || len(r.RejectedMetadataNames) > maxRejectedNames {
		t.Fatalf("invalid metadata produced per-file noise: warnings=%d names=%d", len(r.Warnings), len(r.RejectedMetadataNames))
	}
	for _, dep := range r.Deps {
		if strings.Contains(dep.Raw, "payload") || len(dep.Version) > maxVersionBytes {
			t.Fatalf("rejected bytes leaked into component: %+v", dep)
		}
	}
}

func TestRejectedMetadataEvidenceRemainsBounded(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 80; i++ {
		name := fmt.Sprintf("%03d/%s/padding.version", i, strings.Repeat("д", 90))
		writeMetadataFixture(t, dir, name, strings.Repeat("binary\x00", 100))
	}
	r, err := Extract(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r.RejectedMetadata != 80 || r.Count != 0 || len(r.RejectedMetadataNames) != maxRejectedNames || len(r.Warnings) != 0 {
		t.Fatalf("bad aggregate counts: rejected=%d components=%d names=%d", r.RejectedMetadata, r.Count, len(r.RejectedMetadataNames))
	}
	for _, name := range r.RejectedMetadataNames {
		if len(name) > maxRejectedNameBytes || !utf8.ValidString(name) {
			t.Errorf("unbounded or invalid evidence name: %d bytes", len(name))
		}
	}
	encoded, err := json.Marshal(r)
	if err != nil || len(encoded) > 4096 || strings.Contains(string(encoded), "binary") {
		t.Fatalf("invalid metadata inflated or leaked into JSON: bytes=%d error=%v", len(encoded), err)
	}
}

func TestMarkerLimitDoesNotTruncateLegitimateGoModule(t *testing.T) {
	dir := t.TempDir()
	text := "module example.org/app\n" + strings.Repeat("// valid explanatory comment\n", 300) + "require example.org/pkg v1.2.3\n"
	if len(text) <= maxMarkerMetadataBytes {
		t.Fatal("fixture does not exercise separate Go module budget")
	}
	writeMetadataFixture(t, dir, "go.mod", text)
	r, err := Extract(dir)
	if err != nil || r.Incomplete || r.RejectedMetadata != 0 || r.Count != 1 {
		t.Fatalf("4 KiB marker cap broke module inventory: %+v (%v)", r, err)
	}
}
