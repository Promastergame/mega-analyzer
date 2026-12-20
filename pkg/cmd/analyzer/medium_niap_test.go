package main

import (
	"io"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"testing"

	"mega-analyzer/pkg/internal/niap"
	"mega-analyzer/pkg/internal/types"
)

// Review round: the NIAP finding mapping. The old `!m.Matched` condition
// reported clean negative rules ("AES-ECB used" with no match) and stayed
// silent on real hits — this pins the Status-based mapping.

func TestNiapFindingMapping(t *testing.T) {
	cases := []struct {
		match   niap.Match
		wantOK  bool
		wantSev types.Severity
	}{
		// Found anti-pattern → real finding.
		{niap.Match{RuleID: "ANTI", Status: niap.StatusFailed, Matched: true, Locations: []niap.Location{{File: "App.smali", Line: 2}}}, true, types.SeverityMedium},
		{niap.Match{RuleID: "FTP_DIT_EXT.1.1-tls-bypass", Status: niap.StatusFailed, Matched: true, Locations: []niap.Location{{File: "App.smali", Line: 3}}}, true, types.SeverityHigh},
		{niap.Match{RuleID: "FCS_STO_EXT.1.1-plaintext-secrets", Status: niap.StatusFailed, Matched: true, Locations: []niap.Location{{File: "App.smali", Line: 4}}}, true, types.SeverityHigh},
		{niap.Match{RuleID: "unlocated", Status: niap.StatusFailed, Matched: true}, false, 0},
		// Absent positive pattern → compliance gap, not a proved vulnerability.
		{niap.Match{RuleID: "POS", Status: niap.StatusFailed, Matched: false}, false, 0},
		// Clean negative rule (anti-pattern NOT found) → silence.
		{niap.Match{RuleID: "ANTI", Status: niap.StatusPassed, Matched: false}, false, 0},
		// Satisfied positive rule → silence.
		{niap.Match{RuleID: "POS", Status: niap.StatusPassed, Matched: true}, false, 0},
		// Manual-review checklist items stay in sidecar, never findings.
		{niap.Match{RuleID: "MAN", Status: niap.StatusManual, Matched: false}, false, 0},
	}
	for _, tc := range cases {
		sev, reason, ok := niapFinding(tc.match)
		if ok != tc.wantOK {
			t.Errorf("%s/%s: ok = %v, want %v",
				tc.match.RuleID, tc.match.Status, ok, tc.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if sev != tc.wantSev {
			t.Errorf("%s/%s: severity = %v, want %v",
				tc.match.RuleID, tc.match.Status, sev, tc.wantSev)
		}
		if reason == "" {
			t.Errorf("%s/%s: empty reason", tc.match.RuleID, tc.match.Status)
		}
	}
}

func TestNIAPExportsOnlyLocatedObservedFailures(t *testing.T) {
	target, output := testutil.TempDir(t), testutil.TempDir(t)
	source := filepath.Join(target, "smali", "app", "TLS.smali")
	if err := os.MkdirAll(filepath.Dir(source), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte(`.class public Lapp/TLS;
.method public run()V
sget-object v0, Lorg/apache/http/conn/ssl/SSLSocketFactory;->ALLOW_ALL_HOSTNAME_VERIFIER:Lorg/apache/http/conn/ssl/X509HostnameVerifier;
return-void
.end method`), 0600); err != nil {
		t.Fatal(err)
	}
	app := NewApp()
	app.opts = &CLIOptions{EnableNIAP: true}
	app.output = NewOutputWithWriter(Theme{}, true, io.Discard)
	result := types.NewAnalysisResult(target)
	app.runMediumModules(result, target, output, "")
	if len(result.ArtifactFindings) != 1 {
		t.Fatalf("checklist or missing-manifest noise exported: %+v", result.ArtifactFindings)
	}
	finding := result.ArtifactFindings[0]
	if finding.Path != "smali/app/TLS.smali" || finding.Severity != types.SeverityHigh || finding.Payload == "" {
		t.Fatalf("actual TLS evidence lost: %+v", finding)
	}
}
