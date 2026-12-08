package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func TestRecoveredEndpointCandidatesExcludeKnownContext(t *testing.T) {
	const path = "recovered_code/stage.dex#code/app/logic/system/r0.smali"
	r := types.NewAnalysisResult("")
	f := &types.FileAnalysis{Path: path, IsAppCode: true}
	r.Files[path] = f
	for _, value := range []string{
		"https://issuetracker.google.com/issues/new?component=413107&template=1096568",
		"https://www.bing.com/", "https://google.com", "https://facebook.com/",
		"http://checkip.amazonaws.com", "https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip",
		"http://10.111.222.1", "https://8.8.8.8", "https://[2001:4860:4860::8888]/",
		"http://fsf.org/", "https://img.icons8.com/controller.png",
	} {
		f.Matches = append(f.Matches, types.Match{Pattern: value})
	}
	if findings := recoveredEndpointFindings(r); len(findings) != 0 {
		t.Fatalf("context-only stage produced HIGH endpoints: %+v", findings)
	}
	for _, value := range []string{"https://controller.example/api", "https://api.telegram.org/bot123/sendMessage", "https://api.ipify.org:8443/upload"} {
		f.Matches = append(f.Matches, types.Match{Pattern: value})
	}
	findings := recoveredEndpointFindings(r)
	if len(findings) != 1 {
		t.Fatalf("real endpoint finding missing: %+v", findings)
	}
	description := findings[0].Description
	for _, want := range []string{"controller.example", "api.telegram.org", "api.ipify.org:8443"} {
		if !strings.Contains(description, want) {
			t.Errorf("real candidate %q lost: %s", want, description)
		}
	}
	for _, unwanted := range []string{"www.bing.com", "checkip.amazonaws.com", "issuetracker.google.com", "10.111.222.1", "8.8.8.8"} {
		if strings.Contains(description, unwanted) {
			t.Errorf("context %q promoted: %s", unwanted, description)
		}
	}
	if strings.Contains(description, "contacts these hosts at runtime") {
		t.Fatal("constant evidence asserted observed runtime behavior")
	}
}

func TestRecoveredEndpointCandidatesRespectExactRecoveredURLContext(t *testing.T) {
	const path = "recovered_code/stage.dex#code/app/Config.smali"
	const page = "https://tenant.example.es/"
	const endpoint = "https://tenant.example.es/telemetry/v3"
	const dependency = "https://cdn.example.es/85"
	r := types.NewAnalysisResult("")
	f := &types.FileAnalysis{Path: path, IsAppCode: true, NetworkReferences: []types.NetworkReference{
		{URL: page, Source: "pure_static_call: decoder", Recovered: true},
		{URL: endpoint, Source: "pure_static_prefix: decoder; selected return unverified", Recovered: true},
		{URL: dependency, Source: "static_asset_decryption: assets/page.html", Recovered: true},
	}}
	for _, value := range []string{page, endpoint, dependency} {
		f.Matches = append(f.Matches, types.Match{Pattern: value})
	}
	r.Files[path] = f
	findings := recoveredEndpointFindings(r)
	if len(findings) != 1 || !strings.Contains(findings[0].Description, endpoint) || strings.Contains(findings[0].Description, page+",") || strings.Contains(findings[0].Description, dependency) {
		t.Fatalf("context-only URLs became endpoint finding or concrete path was lost: %+v", findings)
	}
	if !strings.Contains(findings[0].Description, "contains 1 external endpoint") {
		t.Fatalf("homepage borrowed role from another path: %+v", findings)
	}
	f.NetworkReferences = append(f.NetworkReferences, types.NetworkReference{URL: page, Role: "C2 / Exfil candidate", Source: "Static URL argument context"})
	findings = recoveredEndpointFindings(r)
	if len(findings) != 1 || !strings.Contains(findings[0].Description, "contains 2 external endpoint") {
		t.Fatalf("explicit request lost to homepage fallback: %+v", findings)
	}
}

func TestHiddenArrayAndPlaintextEmailsIgnoreSSHIdentifiers(t *testing.T) {
	ids := []string{"auth-agent@openssh.com", "auth-agent-req@openssh.com", "hardlink@openssh.com", "keepalive@jcraft.com", "no-more-sessions@openssh.com", "posix-rename@openssh.com", "statvfs@openssh.com", "zlib@openssh.com"}
	for _, encoding := range []string{"plaintext", "UTF-16"} {
		t.Run(encoding, func(t *testing.T) {
			var input strings.Builder
			for _, value := range append(ids, "operator@openssh.com") {
				if encoding == "UTF-16" {
					input.WriteString(hiddenArrayBlockWords(value) + "\n")
				} else {
					input.WriteString(`const-string v0, "` + value + "\"\n")
				}
			}
			found := false
			for _, match := range runHiddenArrayDetector(t, input.String()) {
				if match.Category != types.CategoryEmailAddress {
					continue
				}
				if networkrefs.IsSSHProtocolIdentifier(match.Pattern) {
					t.Errorf("SSH identifier became email: %+v", match)
				}
				found = found || match.Pattern == "operator@openssh.com"
			}
			if !found {
				t.Fatal("real email at same host was suppressed or consumed by SSH match cap")
			}
		})
	}
}

func TestExternalIPLookupsAreInventoryForPlaintextAndArray(t *testing.T) {
	for _, value := range []string{"http://checkip.amazonaws.com", "https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip"} {
		t.Run(value, func(t *testing.T) {
			for _, hidden := range []bool{false, true} {
				f := &types.FileAnalysis{Path: "smali/app/logic/system/r0.smali"}
				content := `const-string v0, "` + value + `"`
				if hidden {
					content = hiddenArrayBlockWords(value)
				}
				ctx := &FileDetectContext{Content: []byte(content), ContentLower: []byte(strings.ToLower(content)), FileType: types.FileTypeSmali}
				if hidden {
					NewHiddenArrayStringsDetector().Detect(ctx, f)
				} else {
					NewEndpointDetector().Detect(ctx, f)
				}
				if len(f.Matches) != 1 || len(f.NetworkReferences) != 1 {
					t.Fatalf("hidden=%v: expected one inventory match and source reference: %+v", hidden, f)
				}
				m := f.Matches[0]
				if m.Metadata["network_role"] != networkrefs.ExternalIPLookupRole || m.Metadata["rule_id"] != "network.external_ip_lookup" || m.IsCritical || m.Score != 0 || m.Category != types.CategoryNetwork || m.Severity != types.SeverityInfo {
					t.Errorf("hidden=%v: lookup promoted to threat: %+v", hidden, m)
				}
			}
		})
	}
}

func TestEndpointContextDoesNotBypassLoopbackSkip(t *testing.T) {
	for _, endpoint := range []string{"http://127.0.0.1:3000/test", "http://0.0.0.0:5000/health", "http://[::1]:3000/test", "http://[::]:5000/health"} {
		if matches := detect(`const-string v0, "` + endpoint + `"`); len(matches) != 0 {
			t.Errorf("loopback/bind address bypassed existing endpoint skip: %s: %+v", endpoint, matches)
		}
	}
}
