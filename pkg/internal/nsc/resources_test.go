package nsc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader/axml"
)

func TestLocateUsesManifestResourceDefaultBeforeObfuscatedVariant(t *testing.T) {
	directory := t.TempDir()
	table := &axml.ResourceTable{Packages: []axml.ResourcePackage{{ID: 0x7f, Types: []axml.ResourceType{{ID: 1, Name: "xml", Entries: []axml.ResourceEntry{{ID: 0, Name: "network_security_config", Values: []axml.ConfigValue{
		{Config: "v28", Value: "res/2Q.xml"}, {Config: "default", Value: "res/8G.xml"},
	}}}}}}}}
	data, err := json.Marshal(table)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		"AndroidManifest.xml":                 []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:networkSecurityConfig="@xml/network_security_config" android:usesCleartextTraffic="true"/></manifest>`),
		"resources.arsc.json":                 data,
		"res/8G.xml":                          []byte(`<network-security-config><base-config><trust-anchors><certificates src="user"/></trust-anchors></base-config><domain-config cleartextTrafficPermitted="true"><domain>res-litaos.coocaa.asia</domain></domain-config><debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides></network-security-config>`),
		"res/2Q.xml":                          []byte(`<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>`),
		"res/xml/network_security_config.xml": []byte(`<network-security-config><base-config cleartextTrafficPermitted="false"/></network-security-config>`),
	} {
		file := filepath.Join(directory, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if got := Locate(directory); !strings.HasSuffix(filepath.ToSlash(got), "res/8G.xml") {
		t.Fatalf("standalone audit selected lexical variant/decoy instead of referenced default: %s", got)
	}
	report, err := AuditDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Present || !hasIssueID(report, "nsc_base_user_trust_anchors") || !hasIssueID(report, "nsc_domain_cleartext_permitted") {
		t.Fatalf("referenced policy audit is incomplete: %+v", report)
	}
	if hasIssueID(report, "nsc_manifest_cleartext_override") || hasIssueID(report, "nsc_debug_overrides_user_trust") {
		t.Fatalf("inactive release/debug or overridden manifest policy became an active weakness: %+v", report.Issues)
	}
	for _, issue := range report.Issues {
		if issue.ID == "nsc_debug_overrides_present" && issue.Severity != SevInfo {
			t.Fatalf("inactive debug policy has risk severity: %+v", issue)
		}
	}
}

func TestLocateDoesNotSubstituteUnreferencedNamedPolicy(t *testing.T) {
	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, "res", "xml"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "AndroidManifest.xml"), []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:networkSecurityConfig="@xml/missing"/></manifest>`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "res", "xml", "network_security_config.xml"), []byte(`<network-security-config><base-config cleartextTrafficPermitted="true"/></network-security-config>`), 0644); err != nil {
		t.Fatal(err)
	}
	if got := Locate(directory); got != "" {
		t.Fatalf("unrelated filename replaced referenced policy: %s", got)
	}
}

func TestAuditPolicyNamespaceAttributesCannotOverrideUserTrust(t *testing.T) {
	for _, tc := range []struct {
		source string
		user   bool
	}{
		{`<network-security-config xmlns:x="urn:x"><base-config><trust-anchors><certificates src="user" x:src="system"/></trust-anchors></base-config></network-security-config>`, true},
		{`<network-security-config xmlns:x="urn:x"><base-config><trust-anchors><certificates src="system" x:src="user"/></trust-anchors></base-config></network-security-config>`, false},
		{`<network-security-config xmlns:x="urn:x"><base-config><trust-anchors><x:certificates src="user"/></trust-anchors></base-config></network-security-config>`, false},
	} {
		report, err := AuditBytes("fixture", []byte(tc.source))
		if err != nil || report.BaseHasUserTrustAnchor != tc.user {
			t.Fatalf("namespaced mutation changed trust semantics: %v %+v", err, report)
		}
	}
}
