package main

import (
	"archive/zip"
	"context"
	"encoding/json"
	"io"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/nsc"
	"mega-analyzer/pkg/internal/pipeline"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

func TestLocalAdplayerNSCNativeAndSidecarDedup(t *testing.T) {
	const sample = "../../../viruses/9fd5973d8c7d65f6bc65297138ce08905f4c2613319df48ccfca7c7c6d106a40.apk"
	archive, err := zip.OpenReader(sample)
	if os.IsNotExist(err) {
		t.Skip("local adplayer APK fixture unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	target, output := testutil.TempDir(t), testutil.TempDir(t)
	var extracted int
	for _, entry := range archive.File {
		if !slices.Contains([]string{"AndroidManifest.xml", "resources.arsc", "res/8G.xml"}, entry.Name) {
			continue
		}
		reader, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(target, filepath.FromSlash(entry.Name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		extracted++
	}
	if extracted != 3 {
		t.Fatal("sample lacks expected manifest, resource table and policy")
	}
	cfg := config.DefaultConfig()
	cfg.Workers = 1
	cfg.EnableCallGraph = false
	cfg.EnableDeobfuscation = false
	cfg.EnableCrackPointAnalysis = false
	cfg.EnableAnomalyDetection = false
	cfg.EnableDataFlow = false
	p, err := pipeline.NewPipeline(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Run(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp()
	app.opts = &CLIOptions{EnableNSCAudit: true}
	app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
	app.runSidecarModules(result, target, output, "")
	pipeline.RefreshTypedFindings(result)
	for rule, severity := range map[string]string{
		"android.network_security.user_ca_trust":       "high",
		"android.network_security.cleartext_permitted": "medium",
	} {
		if !slices.ContainsFunc(result.Findings, func(item finding.Finding) bool { return item.RuleID == rule && item.Severity == severity }) {
			t.Errorf("sample lost native finding %s (%s)", rule, severity)
		}
	}
	for _, item := range result.Findings {
		if item.RuleID == "manifestaudit.nsc_base_user_trust_anchors" || item.RuleID == "manifestaudit.nsc_domain_cleartext_permitted" {
			t.Errorf("sample policy produced duplicate sidecar finding: %+v", item)
		}
	}
	view := report.NewViewBuilder(result, report.DefaultOptions()).Build()
	if slices.ContainsFunc(view.Intelligence.IOCs, func(item report.IOC) bool { return item.Value == "localhost" }) {
		t.Fatal("localhost policy scope became an operational IOC")
	}
	data, err := os.ReadFile(filepath.Join(output, "mobsf", "nsc_audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	var audit nsc.Report
	if err := json.Unmarshal(data, &audit); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(audit.DomainsCleartextPermitted, "localhost") || len(audit.DomainsCleartextPermitted) != 10 {
		t.Fatalf("standalone audit lost real policy scopes: %+v", audit.DomainsCleartextPermitted)
	}
	for _, issue := range audit.Issues {
		if issue.ID == "nsc_domain_cleartext_permitted" && !nativeNSCCoversIssue(result, target, &audit, issue) {
			t.Fatalf("native evidence does not cover complete actual policy group: %+v", issue)
		}
	}
}

func TestNSCBridgeSuppressesNativeDuplicatesButKeepsStandaloneAudit(t *testing.T) {
	target, output := testutil.TempDir(t), testutil.TempDir(t)
	const policy = "res/xml/network_security_config.xml"
	if err := os.MkdirAll(filepath.Join(target, "res", "xml"), 0700); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{
		"AndroidManifest.xml": `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="app.test"><application android:networkSecurityConfig="@xml/network_security_config"/></manifest>`,
		policy:                `<network-security-config><base-config><trust-anchors><certificates src="user"/></trust-anchors></base-config><domain-config cleartextTrafficPermitted="true"><domain>api.example.com</domain></domain-config><debug-overrides><trust-anchors><certificates src="system"/></trust-anchors></debug-overrides></network-security-config>`,
	} {
		if err := os.WriteFile(filepath.Join(target, filepath.FromSlash(path)), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result := types.NewAnalysisResult(target)
	result.Files[policy] = &types.FileAnalysis{Path: policy, RelPath: policy, Matches: []types.Match{
		nscDuplicateNativeMatch("android.network_security.user_ca_trust", policy, "base-config", types.SeverityHigh),
		nscDuplicateNativeMatch("android.network_security.cleartext_permitted", policy, "domain api.example.com", types.SeverityMedium),
	}}
	app := NewApp()
	app.opts = &CLIOptions{EnableNSCAudit: true}
	app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
	// Exercise both layers of isolated module views used by a production run.
	app.runSidecarModules(result, target, output, "")
	for _, artifact := range result.ArtifactFindings {
		if strings.HasPrefix(artifact.Reason, "[nsc_base_user_trust_anchors]") || strings.HasPrefix(artifact.Reason, "[nsc_domain_cleartext_permitted]") {
			t.Fatalf("combined result duplicated native policy finding: %+v", artifact)
		}
	}
	pipeline.RefreshTypedFindings(result)
	for _, item := range result.Findings {
		if item.RuleID == "manifestaudit.nsc_base_user_trust_anchors" || item.RuleID == "manifestaudit.nsc_domain_cleartext_permitted" {
			t.Fatalf("canonical findings reintroduced a suppressed sidecar issue: %+v", item)
		}
	}
	var audit nsc.Report
	data, err := os.ReadFile(filepath.Join(output, "mobsf", "nsc_audit.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &audit); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"nsc_base_user_trust_anchors", "nsc_domain_cleartext_permitted", "nsc_debug_overrides_present"} {
		found := false
		for _, issue := range audit.Issues {
			found = found || issue.ID == id
		}
		if !found {
			t.Errorf("standalone NSC sidecar lost %s: %+v", id, audit.Issues)
		}
	}
	standalone := types.NewAnalysisResult(target)
	app.runNSCAudit(standalone, target, testutil.TempDir(t), nil)
	if len(standalone.ArtifactFindings) != len(audit.Issues) {
		t.Fatalf("sidecar-only run should retain its issues: %+v", standalone.ArtifactFindings)
	}
}

func TestNativeNSCDedupRequiresSamePolicyAndCompleteScope(t *testing.T) {
	target := testutil.TempDir(t)
	const policy = "res/8G.xml"
	result := types.NewAnalysisResult(target)
	result.Files[policy] = &types.FileAnalysis{Path: policy, Matches: []types.Match{
		nscDuplicateNativeMatch("android.network_security.user_ca_trust", policy, "base-config", types.SeverityHigh),
		nscDuplicateNativeMatch("android.network_security.cleartext_permitted", policy, "domain api.example.com", types.SeverityMedium),
	}}
	for _, test := range []struct {
		name, source, id, domain string
		covered                  bool
	}{
		{"base", policy, "nsc_base_user_trust_anchors", "", true},
		{"absolute source", filepath.Join(target, filepath.FromSlash(policy)), "nsc_base_user_trust_anchors", "", true},
		{"domain", policy, "nsc_domain_cleartext_permitted", "api.example.com", true},
		{"domain normalized", policy, "nsc_domain_cleartext_permitted", "API.EXAMPLE.COM.", true},
		{"other policy", "res/xml/other.xml", "nsc_base_user_trust_anchors", "", false},
		{"nested APK", "assets/payload.apk!/res/8G.xml", "nsc_base_user_trust_anchors", "", false},
		{"foreign absolute", filepath.Join(filepath.Dir(target), "another-apk", filepath.FromSlash(policy)), "nsc_base_user_trust_anchors", "", false},
		{"different domain", policy, "nsc_domain_cleartext_permitted", "other.example.com", false},
		{"partial domain group", policy, "nsc_domain_cleartext_permitted", "api.example.com,other.example.com", false},
		{"base cannot cover domain", policy, "nsc_domain_user_trust", "api.example.com", false},
		{"debug not covered by base", policy, "nsc_debug_overrides_user_trust", "", false},
		{"inventory stays", policy, "nsc_debug_overrides_present", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := nativeNSCCoversIssue(result, target, &nsc.Report{Source: test.source}, nsc.Issue{ID: test.id, Domain: test.domain})
			if got != test.covered {
				t.Fatalf("coverage = %t, want %t", got, test.covered)
			}
		})
	}
}

func nscDuplicateNativeMatch(rule, source, scope string, severity types.Severity) types.Match {
	return types.Match{
		SourceLocation: types.SourceLocation{File: source, Line: 1},
		Categorized:    types.Categorized{Category: types.CategoryInsecureTLS},
		Severity:       severity,
		Metadata:       map[string]string{"rule_id": rule, "finding_kind": "vulnerability"},
		Evidence:       []finding.Evidence{finding.NewEvidence("android_network_security_policy", "Policy scope", scope+": policy setting", finding.Location{File: source, Line: 1})},
	}
}
