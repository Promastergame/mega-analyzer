package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestAggressiveAdwareRequiresResolvedAdvertisingLoad(t *testing.T) {
	engine := behaviorRuleEngine(t)
	permissions := []string{"android.permission.SYSTEM_ALERT_WINDOW", "android.permission.RECEIVE_BOOT_COMPLETED"}
	const domains = "const-string v6, \"doubleclick.net\"\nconst-string v7, \"googlesyndication.com\"\n"
	const load = "invoke-virtual {v0, v2}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V"
	const url = "const-string v2, \"https://ads.doubleclick.net/show\"\n"
	for _, tc := range []struct {
		name, body, severity string
	}{
		{"blocklist_and_unknown_load", domains + "invoke-virtual {p2, v6}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z\n" + load, "info"},
		{"unrelated_non_ad_load", domains + "const-string v2, \"https://example.org/home\"\n" + load, "info"},
		{"different_register", domains + url + strings.ReplaceAll(load, "{v0, v2}", "{v0, v3}"), "info"},
		{"overwritten_argument", domains + url + "move-object v2, p2\n" + load, "info"},
		{"branch", domains + url + "if-eqz v4, :next\n:next\n" + load, "info"},
		{"domain_in_url_path", domains + "const-string v2, \"https://example.org/doubleclick.net\"\n" + load, "info"},
		{"domain_suffix_spoof", domains + "const-string v2, \"https://doubleclick.net.example.org/show\"\n" + load, "info"},
		{"non_http", domains + "const-string v2, \"javascript:doubleclick.net\"\n" + load, "info"},
		{"resolved_ad_url", domains + url + load, "medium"},
		{"alias", domains + url + "move-object v3, v2\n" + strings.ReplaceAll(load, "{v0, v2}", "{v0, v3}"), "medium"},
		{"headers_overload", domains + url + strings.ReplaceAll(strings.ReplaceAll(load, "{v0, v2}", "{v0, v2, v3}"), "(Ljava/lang/String;)V", "(Ljava/lang/String;Ljava/util/Map;)V"), "medium"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := behaviorFixture(t, tc.body)
			result, found := behaviorResult(evaluateOneFileScoped(engine, file, permissions), "adware_aggressive")
			if !found || result.Severity != tc.severity {
				t.Fatalf("adware severity=%q want=%q found=%v: %+v", result.Severity, tc.severity, found, result)
			}
			match := buildRuleMatch(result)
			if tc.severity == "info" {
				if result.Score != 0 || result.FindingKind != "inventory" || match.Explanation.Status != "observation" {
					t.Fatalf("unlinked domain retained a malware score: %+v", result)
				}
			} else if result.Score != 55 || result.FindingKind != "malware" || len(result.Evidence) == 0 || result.Evidence[0].Expected != advertisingLoadFact || !strings.Contains(result.Evidence[0].Source.Snippet, "Resolved URL:") || match.MethodName != "run" {
				t.Fatalf("confirmed load lost its concrete argument witness: %+v", result)
			}
		})
	}
}

func TestAggressiveAdwareDoesNotJoinMethodsOrFiles(t *testing.T) {
	engine := behaviorRuleEngine(t)
	permissions := []string{"android.permission.SYSTEM_ALERT_WINDOW", "android.permission.RECEIVE_BOOT_COMPLETED"}
	file := behaviorFixture(t, "const-string v2, \"https://ads.doubleclick.net/show\"")
	load := behaviorFixture(t, "const-string v6, \"doubleclick.net\"\ninvoke-virtual {v0, v2}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V")
	file.SmaliClass.Methods[0].Name = "shouldInterceptRequest"
	load.SmaliClass.Methods[0].Name = "shouldOverrideUrlLoading"
	file.SmaliClass.Methods = append(file.SmaliClass.Methods, load.SmaliClass.Methods...)
	if result, found := behaviorResult(evaluateOneFileScoped(engine, file, permissions), "adware_aggressive"); !found || result.Severity != "info" {
		t.Fatalf("literal in another method lent its URL to loadUrl: %+v", result)
	}
	file = behaviorFixture(t, "const-string v2, \"https://ads.doubleclick.net/show\"")
	file.Path, load.Path = "a.smali", "z.smali"
	p := &Pipeline{result: &types.AnalysisResult{Files: map[string]*types.FileAnalysis{file.Path: file, load.Path: load}}, rulesEngine: engine}
	if result, found := behaviorResult(p.evaluateFileScopedCombos(permissions), "adware_aggressive"); !found || result.Severity != "info" {
		t.Fatalf("literal in another file lent its URL to loadUrl: %+v", result)
	}
}

func TestAggressiveAdwareConcreteLoadWinsOverEarlierInventory(t *testing.T) {
	coPresence := behaviorFixture(t, "const-string v6, \"doubleclick.net\"\ninvoke-virtual {v0, v2}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V")
	proof := behaviorFixture(t, "const-string v2, \"https://ads.doubleclick.net/show\"\ninvoke-virtual {v0, v2}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V")
	coPresence.Path, proof.Path = "a.smali", "z.smali"
	p := &Pipeline{result: &types.AnalysisResult{Files: map[string]*types.FileAnalysis{coPresence.Path: coPresence, proof.Path: proof}}, rulesEngine: behaviorRuleEngine(t)}
	result, found := behaviorResult(p.evaluateFileScopedCombos([]string{"android.permission.SYSTEM_ALERT_WINDOW", "android.permission.RECEIVE_BOOT_COMPLETED"}), "adware_aggressive")
	if !found || result.Severity != "medium" || result.MatchedFile != "z.smali" {
		t.Fatalf("earlier blocklist hid the resolved ad URL load: %+v", result)
	}
}
