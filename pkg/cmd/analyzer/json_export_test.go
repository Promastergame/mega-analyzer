package main

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/report"
)

// analysis.json is opt-in. The three spellings of the old default and the
// new -json-export resolve to one body policy.
func TestJSONExportModeResolution(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"off by default", []string{"-t", "./app"}, ""},
		{"export compact", []string{"-t", "./app", "-json-export=compact"}, "compact"},
		{"export app, case and space tolerated", []string{"-t", "./app", "-json-export", " App "}, "app"},
		{"export full", []string{"-t", "./app", "-json-export=full"}, "full"},
		{"json-compact shorthand", []string{"-t", "./app", "-json-compact"}, "compact"},
		{"export wins over shorthand", []string{"-t", "./app", "-json-compact", "-json-export=app"}, "app"},
		{"legacy no-json still silences an export", []string{"-t", "./app", "-json-compact", "-no-json", "-json-export=full"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts, err := NewCLIParser().Parse(tc.args)
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if err := opts.Validate(); err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
			if got := opts.JSONExportMode(); got != tc.want {
				t.Errorf("JSONExportMode() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestJSONExportRejectsUnknownMode(t *testing.T) {
	opts, err := NewCLIParser().Parse([]string{"-t", "./app", "-json-export=everything"})
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	err = opts.Validate()
	if err == nil || !strings.Contains(err.Error(), `invalid --json-export "everything"`) {
		t.Fatalf("Validate() error = %v, want an invalid --json-export error", err)
	}
}

// The registry must honour -no-html / the JSON opt-in after every With*
// builder: those rebuild the generator list and used to bring a disabled
// exporter back.
func TestGeneratorRegistryDisableSurvivesRebuilds(t *testing.T) {
	opts := &CLIOptions{}
	if opts.JSONExportMode() != "" {
		t.Fatal("analysis.json must be off unless a flag opts in")
	}

	registry := NewGeneratorRegistry(nil, report.MarkdownOptions{})
	registry.DisableHTML()
	registry.DisableJSON()
	registry.WithArtifacts(nil).WithJSONCompact(true)
	if names := registry.generatorNames(); strings.Join(names, ",") != "Markdown report,JSON report" {
		t.Fatalf("disabled exporters came back after a rebuild: %v", names)
	}

	registry = NewGeneratorRegistry(nil, report.MarkdownOptions{})
	registry.WithArtifacts(nil)
	registry.DisableJSON()
	if names := registry.generatorNames(); strings.Join(names, ",") != "Markdown report,HTML report" {
		t.Fatalf("want the default set without analysis.json, got %v", names)
	}
}

func TestReportFilesCanAllBeDisabled(t *testing.T) {
	opts, err := NewCLIParser().Parse([]string{"-t", "./app", "-json-compact", "-no-json", "-no-html", "-no-md"})
	if err != nil {
		t.Fatal(err)
	}
	if !opts.NoMarkdown || !opts.NoHTML || opts.JSONExportMode() != "" {
		t.Fatal("explicit disables did not override the report defaults")
	}

	registry := NewGeneratorRegistry(nil, report.MarkdownOptions{})
	registry.DisableMarkdown()
	registry.DisableHTML()
	registry.DisableJSON()
	registry.WithArtifacts(nil)
	if names := registry.generatorNames(); len(names) != 0 {
		t.Fatalf("disabled exporters came back after a rebuild: %v", names)
	}
}
