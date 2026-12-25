package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func TestFirebaseAndDocumentationReferencesStayOutOfIOCExports(t *testing.T) {
	values := []string{
		"https://retouch.page.link/Best",
		"https://www.w3.org/2001/XMLSchema",
		"http://www.w3.org/ns/ttml#parameter",
		"http://xmlpull.org/v1/doc/features.html#process-namespaces",
		"https://ns.adobe.com/xap/1.0/",
		"https://developer.android.com/training/articles/direct-boot",
		"https://developer.android.com/build/agp-upgrade-assistant",
		"https://developer.apple.com/documentation/swift",
		"https://developers.google.com/identity",
		"https://youtrack.jetbrains.com/issue/KT-55980",
		"https://issuetracker.google.com/issues/12345",
		"https://support.google.com/accounts/answer/32050",
		"https://support.google.com/dfp_premium/answer/7160685#push",
		"https://aomedia.org/av1/",
		"https://tizen.org/developer",
		"http://tizen.org/system/model_name",
		"http://tizen.org/feature/platform.version",
	}
	r := types.NewAnalysisResult("fixture.apk")
	f := &types.FileAnalysis{Path: "smali/app/Client.smali", IsAppCode: true}
	for _, value := range values {
		f.NetworkReferences = append(f.NetworkReferences, types.NetworkReference{URL: value})
		// Older detector matches duplicate URLs and their canonical host. They
		// must not turn documentation anchors into independent endpoints.
		f.Matches = append(f.Matches, types.Match{Categorized: types.Categorized{Category: types.CategoryNetworkEndpoint}, Pattern: value, Text: value})
	}
	r.Files[f.Path] = f

	indicators := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	intel := buildStaticIntelligence(r, indicators)
	if len(intel.References) == 0 {
		t.Fatalf("expected URLs in Context references, got %+v", intel.References)
	}
	for _, value := range values {
		host := strings.TrimPrefix(value, "https://")
		host, _, _ = strings.Cut(host, "/")
		if hasIOC(intel.IOCs, "domain", host) {
			t.Errorf("documentation/share reference became IOC: %s", host)
		}
	}
	exports := intelligenceExports(intel, time.Time{})
	var exported StaticIntelligenceView
	if err := json.Unmarshal([]byte(exports["IOC.json"]), &exported); err != nil {
		t.Fatal(err)
	}
	if len(exported.References) != len(intel.References) || hasIOC(exported.IOCs, "domain", "retouch.page.link") {
		t.Fatalf("JSON export lost context/IOC separation: refs=%d iocs=%+v", len(exported.References), exported.IOCs)
	}
	for _, format := range []string{"IOC.csv", "IOC.stix.json", "DRAFT.yar"} {
		for _, value := range values {
			if strings.Contains(exports[format], strings.TrimPrefix(value, "https://")) {
				t.Errorf("context reference leaked into %s: %s", format, value)
			}
		}
	}
}

func TestQueryBearingFirebaseLinkRemainsActionableEndpoint(t *testing.T) {
	value := "https://retouch.page.link/Best?link=https://attacker.example/payload"
	r := types.NewAnalysisResult("fixture.apk")
	r.Files["smali/app/Client.smali"] = &types.FileAnalysis{Path: "smali/app/Client.smali", IsAppCode: true,
		NetworkReferences: []types.NetworkReference{{URL: value}}}
	indicators := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	intel := buildStaticIntelligence(r, indicators)
	if !hasIOC(intel.IOCs, "domain", "retouch.page.link") {
		t.Fatalf("query-bearing link endpoint was hidden: %+v", intel.IOCs)
	}
	if len(indicators) != 1 || indicators[0].Role == networkrefs.FirebaseDynamicLinkRole {
		t.Fatal("query-bearing endpoint inherited the context-only Firebase role")
	}
}

func TestReferenceURLsCannotHideRequestOrStagingEvidence(t *testing.T) {
	for _, value := range []string{"https://retouch.page.link/Best", "https://developer.android.com/reference/Activity"} {
		for _, evidence := range []string{"request", "staging"} {
			t.Run(value+"/"+evidence, func(t *testing.T) {
				r := types.NewAnalysisResult("fixture.apk")
				const path = "smali/app/Client.smali"
				r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true,
					NetworkReferences: []types.NetworkReference{{URL: value}}}
				if evidence == "request" {
					r.Files[path].SmaliClass = &types.SmaliClass{Name: "app.Client", Methods: []types.SmaliMethod{{Name: "request",
						Body:         []string{`const-string v0, "` + value + `"`, `invoke-virtual {v1, v0}, Lokhttp3/Request$Builder;->url(Ljava/lang/String;)Lokhttp3/Request$Builder;`},
						StringConsts: []types.StringConstant{{Value: value}},
					}}}
				} else {
					r.Findings = []finding.Finding{{RuleID: "android.dropper.remote_native_payload_staging", Evidence: []finding.Evidence{{
						Type: "static_call_chain", Snippet: value, Location: finding.Location{File: path, Line: 5},
					}}}}
				}
				check := func() {
					t.Helper()
					indicators := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
					if len(indicators) != 1 || isNonTransportReferenceRole(indicators[0].Role) {
						t.Fatalf("reference classification hid %s evidence: %+v", evidence, indicators)
					}
					intel := buildStaticIntelligence(r, indicators)
					if !hasIOC(intel.IOCs, "domain", indicators[0].Value) {
						t.Fatalf("request endpoint missing from IOC export: %+v", intel.IOCs)
					}
				}
				check()
				networkrefs.PreserveHostRoles(r)
				if r.Files[path].SmaliClass != nil {
					r.Files[path].SmaliClass.Methods[0].Body = nil
				}
				check()
			})
		}
	}
}
