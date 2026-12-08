package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/configs"
	"mega-analyzer/pkg/internal/dataflow"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

func behaviorRuleEngine(t *testing.T) *rules.Engine {
	t.Helper()
	data, ok := configs.File("malware_combos.json")
	if !ok {
		t.Fatal("missing malware rules")
	}
	engine := rules.NewEngine()
	if err := engine.LoadRulesFromBytes("malware_indicators", data); err != nil {
		t.Fatal(err)
	}
	return engine
}

func behaviorFixture(t *testing.T, body string) *types.FileAnalysis {
	t.Helper()
	return &types.FileAnalysis{Path: "recovered_code/stage.dex#code/app/Feature.smali", IsAppCode: true,
		SmaliClass: parseCryptoFixture(t, ".class public Lapp/Feature;\n.super Ljava/lang/Object;\n.method public run()V\n.locals 12\n"+body+"\nreturn-void\n.end method")}
}

func behaviorResult(results []rules.RuleEvaluationResult, id string) (rules.RuleEvaluationResult, bool) {
	for _, result := range results {
		if result.RuleID == id {
			return result, true
		}
	}
	return rules.RuleEvaluationResult{}, false
}

func TestHiddenAdvertisingWebViewRequiresSameHiddenObject(t *testing.T) {
	engine := behaviorRuleEngine(t)
	const hidden = "const/16 v1, 0x8\ninvoke-virtual {v0, v1}, Landroid/view/View;->setVisibility(I)V\n"
	const load = "const-string v2, \"https://ads.doubleclick.net/show\"\ninvoke-virtual {v0, v2}, Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V"
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"gone", hidden + load, true},
		{"invisible", strings.ReplaceAll(hidden, "0x8", "0x4") + load, true},
		{"visible", strings.ReplaceAll(hidden, "0x8", "0x0") + load, false},
		{"unknown_visibility", strings.ReplaceAll(hidden, "const/16 v1, 0x8\n", "") + load, false},
		{"domain_only_ad_blocker", load, false},
		{"another_view", hidden + strings.ReplaceAll(load, "{v0, v2}", "{v3, v2}"), false},
		{"overwritten_view", hidden + "new-instance v0, Landroid/webkit/WebView;\n" + load, false},
		{"visible_again", hidden + "const/4 v1, 0x0\ninvoke-virtual {v0, v1}, Landroid/view/View;->setVisibility(I)V\n" + load, false},
		{"branch", hidden + "if-eqz v8, :next\n:next\n" + load, false},
		{"unknown_view_mutation", hidden + "invoke-static {v0}, Lapp/Helper;->change(Landroid/view/View;)V\n" + load, false},
		{"aliased_view", hidden + "move-object v3, v0\n" + strings.ReplaceAll(load, "{v0, v2}", "{v3, v2}"), true},
		{"alias_visible_again", hidden + "move-object v3, v0\nconst/4 v1, 0x0\ninvoke-virtual {v3, v1}, Landroid/view/View;->setVisibility(I)V\n" + load, false},
		{"non_ad_url", hidden + strings.ReplaceAll(load, "ads.doubleclick.net/show", "example.org/show"), false},
		{"ad_word_in_path", hidden + strings.ReplaceAll(load, "ads.doubleclick.net/show", "example.org/doubleclick.net"), false},
		{"ad_suffix_spoof", hidden + strings.ReplaceAll(load, "ads.doubleclick.net/show", "doubleclick.net.example.org/show"), false},
		{"zero_size", "const/4 v4, 0x0\nnew-instance v3, Landroid/view/ViewGroup$LayoutParams;\ninvoke-direct {v3, v4, v4}, Landroid/view/ViewGroup$LayoutParams;-><init>(II)V\ninvoke-virtual {v0, v3}, Landroid/view/View;->setLayoutParams(Landroid/view/ViewGroup$LayoutParams;)V\n" + load, true},
		{"unused_zero_size", "const/4 v4, 0x0\nnew-instance v3, Landroid/view/ViewGroup$LayoutParams;\ninvoke-direct {v3, v4, v4}, Landroid/view/ViewGroup$LayoutParams;-><init>(II)V\n" + load, false},
		{"mutated_zero_size", "const/4 v4, 0x0\nnew-instance v3, Landroid/view/ViewGroup$LayoutParams;\ninvoke-direct {v3, v4, v4}, Landroid/view/ViewGroup$LayoutParams;-><init>(II)V\niput v8, v3, Landroid/view/ViewGroup$LayoutParams;->width:I\ninvoke-virtual {v0, v3}, Landroid/view/View;->setLayoutParams(Landroid/view/ViewGroup$LayoutParams;)V\n" + load, false},
		{"resized_after_application", "const/4 v4, 0x0\nnew-instance v3, Landroid/view/ViewGroup$LayoutParams;\ninvoke-direct {v3, v4, v4}, Landroid/view/ViewGroup$LayoutParams;-><init>(II)V\ninvoke-virtual {v0, v3}, Landroid/view/View;->setLayoutParams(Landroid/view/ViewGroup$LayoutParams;)V\niput v8, v3, Landroid/view/ViewGroup$LayoutParams;->height:I\n" + load, false},
		{"reinitialized_layout_alias", "const/4 v4, 0x0\nnew-instance v3, Landroid/view/ViewGroup$LayoutParams;\ninvoke-direct {v3, v4, v4}, Landroid/view/ViewGroup$LayoutParams;-><init>(II)V\nmove-object v5, v3\nconst/16 v4, 100\ninvoke-direct {v3, v4, v4}, Landroid/view/ViewGroup$LayoutParams;-><init>(II)V\ninvoke-virtual {v0, v5}, Landroid/view/View;->setLayoutParams(Landroid/view/ViewGroup$LayoutParams;)V\n" + load, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fa := behaviorFixture(t, tc.body)
			got, found := behaviorResult(evaluateOneFileScoped(engine, fa, []string{"android.permission.INTERNET"}), "adware_hidden_browser")
			if found != tc.want {
				t.Fatalf("hidden browser=%v want=%v: %+v", found, tc.want, got)
			}
			if found && (got.Severity != "medium" || len(got.Evidence) < 2 || !strings.Contains(got.Evidence[0].Source.Snippet, "Resolved URL:")) {
				t.Fatalf("hidden browser lost its concrete witness: %+v", got)
			}
		})
	}
	fa := behaviorFixture(t, hidden+load)
	if got, found := behaviorResult(evaluateOneFileScoped(engine, fa, nil), "adware_hidden_browser"); found {
		t.Fatalf("hidden WebView without INTERNET permission fired: %+v", got)
	}
}

func TestFileTheftSeverityRequiresFileBytesOnNetworkStream(t *testing.T) {
	engine := behaviorRuleEngine(t)
	const inventory = "invoke-virtual {v9}, Ljava/io/File;->listFiles()[Ljava/io/File;\n"
	const output = "invoke-virtual {v8}, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;\nmove-result-object v3\n"
	const read = "invoke-virtual {v0, v1}, Ljava/io/FileInputStream;->read([B)I\nmove-result v2\n"
	const write = "invoke-virtual {v3, v1}, Ljava/io/OutputStream;->write([B)V"
	for _, tc := range []struct {
		name, body, severity string
	}{
		{"co_presence", inventory + output, "medium"},
		{"linked_bytes", inventory + output + read + write, "high"},
		{"different_buffer", inventory + output + read + strings.ReplaceAll(write, "{v3, v1}", "{v3, v4}"), "medium"},
		{"read_count", inventory + output + read + strings.ReplaceAll(write, "{v3, v1}", "{v3, v2}"), "medium"},
		{"file_stream_not_network", inventory + output + read + "new-instance v3, Ljava/io/FileOutputStream;\n" + write, "medium"},
		{"overwritten_bytes", inventory + output + read + "new-array v1, v5, [B\n" + write, "medium"},
		{"branch", inventory + output + read + "if-eqz v5, :next\n:next\n" + write, "medium"},
		{"unknown_buffer_mutation", inventory + output + read + "invoke-static {v1}, Lapp/Helper;->mutate([B)V\n" + write, "medium"},
		{"unknown_alias_mutation", inventory + output + read + "move-object v4, v1\ninvoke-static {v4}, Lapp/Helper;->mutate([B)V\n" + write, "medium"},
		{"array_mutation", inventory + output + read + "aput-byte v5, v1, v6\n" + write, "medium"},
		{"fill_array_data", inventory + output + read + "fill-array-data v1, :payload\n" + write, "medium"},
		{"fill_array_alias_mutation", inventory + output + read + "move-object v4, v1\nfill-array-data v4, :payload\n" + write, "medium"},
		{"buffer_alias", inventory + output + read + "move-object v4, v1\n" + strings.ReplaceAll(write, "{v3, v1}", "{v3, v4}"), "high"},
		{"wrapped_stream", inventory + output + read + "new-instance v4, Ljava/io/DataOutputStream;\ninvoke-direct {v4, v3}, Ljava/io/DataOutputStream;-><init>(Ljava/io/OutputStream;)V\n" + strings.ReplaceAll(write, "{v3, v1}", "{v4, v1}"), "high"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fa := behaviorFixture(t, tc.body)
			got, found := behaviorResult(evaluateOneFileScoped(engine, fa, []string{"android.permission.INTERNET", "android.permission.READ_EXTERNAL_STORAGE"}), "data_exfil_file_theft")
			if !found || got.Severity != tc.severity {
				t.Fatalf("file theft severity=%q want=%q found=%v: %+v", got.Severity, tc.severity, found, got)
			}
			if got.Severity == "high" {
				if len(got.Evidence) == 0 || got.Evidence[len(got.Evidence)-1].Expected != "collection.file_to_network_write" {
					t.Fatalf("HIGH has no linked file upload witness: %+v", got)
				}
			}
		})
	}
}

func TestUIComponentLaunchTypedFindingIsInventory(t *testing.T) {
	flow := types.DataFlowFinding{Category: "intent_redirection", Source: "Landroid/widget/EditText;->getText()Landroid/text/Editable;",
		Sink: "Landroid/app/Activity;->startActivity(Landroid/content/Intent;)V", Label: uint64(dataflow.LabelUserInput), Severity: "high", Confidence: .99}
	got := typedFindingFromDataFlow(flow, nil)
	if got.Kind != finding.KindInventory || got.Severity != "info" || got.Explanation.Status != "observation" {
		t.Fatalf("UI input promoted to an IPC attack: %+v", got)
	}
	flow.Label |= uint64(dataflow.LabelIntent)
	if got := typedFindingFromDataFlow(flow, nil); got.Kind != finding.KindVulnerability || got.Severity != "high" {
		t.Fatalf("IPC input lost high-severity candidate: %+v", got)
	}
	flow.Label = uint64(dataflow.LabelUserInput)
	for _, source := range []string{
		"Landroid/content/ClipboardManager;->getPrimaryClip()Landroid/content/ClipData;",
		"Landroid/widget/EditText;->getText()Landroid/text/Editable; | Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;",
		"Landroid/widget/EditText;->getText()Landroid/text/Editable; | Landroid/content/ClipboardManager;->getPrimaryClip()Landroid/content/ClipData;",
	} {
		flow.Source = source
		if got := typedFindingFromDataFlow(flow, nil); got.Kind != finding.KindVulnerability || got.Severity != "high" {
			t.Fatalf("non-UI or mixed origin incorrectly downgraded: %+v", got)
		}
	}
	flow.Source = "Landroid/widget/EditText;->getText()Landroid/text/Editable;"
	flow.Path = []types.DataFlowStep{{Type: "component_selector", Method: "Lapp/Input;->open()V", Line: 10}}
	if got := typedFindingFromDataFlow(flow, nil); got.Kind != finding.KindVulnerability || got.Severity != "high" {
		t.Fatalf("explicit component selector incorrectly downgraded: %+v", got)
	}
}

func TestFileTheftConcreteProofWinsOverEarlierCoPresence(t *testing.T) {
	coPresence := behaviorFixture(t, "invoke-virtual {v9}, Ljava/io/File;->listFiles()[Ljava/io/File;\ninvoke-virtual {v8}, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;")
	proof := behaviorFixture(t, "invoke-virtual {v9}, Ljava/io/File;->listFiles()[Ljava/io/File;\ninvoke-virtual {v8}, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;\nmove-result-object v3\ninvoke-virtual {v0, v1}, Ljava/io/FileInputStream;->read([B)I\nmove-result v2\ninvoke-virtual {v3, v1}, Ljava/io/OutputStream;->write([B)V")
	coPresence.Path, proof.Path = "a.smali", "z.smali"
	p := &Pipeline{result: &types.AnalysisResult{Files: map[string]*types.FileAnalysis{coPresence.Path: coPresence, proof.Path: proof}}, rulesEngine: behaviorRuleEngine(t)}
	got, found := behaviorResult(p.evaluateFileScopedCombos([]string{"android.permission.INTERNET", "android.permission.READ_EXTERNAL_STORAGE"}), "data_exfil_file_theft")
	if !found || got.Severity != "high" || got.MatchedFile != "z.smali" {
		t.Fatalf("earlier co-presence hid the concrete proof: %+v", got)
	}
}
