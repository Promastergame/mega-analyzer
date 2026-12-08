package dataflow

import (
	"context"
	"strings"
	"testing"
)

func TestUIInputComponentLaunchIsObservation(t *testing.T) {
	for _, conversion := range []string{
		"",
		"invoke-virtual {v0}, Ljava/lang/Object;->toString()Ljava/lang/String;\nmove-result-object v0",
	} {
		p := NewProgram(DefaultConfig())
		body := []string{
			"invoke-virtual {p0}, Landroid/widget/EditText;->getText()Landroid/text/Editable;",
			"move-result-object v0",
		}
		body = append(body, strings.Split(conversion, "\n")...)
		body = append(body,
			"new-instance v1, Landroid/content/Intent;",
			"invoke-direct {v1}, Landroid/content/Intent;-><init>()V",
			"const-string v2, \"user_query\"",
			"invoke-virtual {v1, v2, v0}, Landroid/content/Intent;->putExtra(Ljava/lang/String;Ljava/lang/CharSequence;)Landroid/content/Intent;",
			"move-result-object v1",
			"invoke-virtual {p1, v1}, Landroid/content/Context;->startActivity(Landroid/content/Intent;)V", "return-void")
		addMethod(p, "Lapp/Input;", "open", "Landroid/widget/EditText;Landroid/content/Context;", "V", true, body...)
		result := p.Analyze(context.Background())
		if len(result.Findings) != 0 || len(result.Observations) != 1 {
			t.Fatalf("UI input became an IPC attack: findings=%+v observations=%+v", result.Findings, result.Observations)
		}
		got := result.Observations[0]
		if got.Severity != "info" || got.Category != "intent_redirection" || got.ExploitChain != "user_input_to_component_launch" {
			t.Fatalf("unexpected UI launch classification: %+v", got)
		}
	}
}

func TestIPCInputComponentLaunchRemainsHigh(t *testing.T) {
	p := NewProgram(DefaultConfig())
	addMethod(p, "Lapp/Receiver;", "onNewIntent", "Landroid/content/Intent;", "V", false,
		"invoke-virtual {p0, p1}, Landroid/app/Activity;->startActivity(Landroid/content/Intent;)V", "return-void")
	result := p.Analyze(context.Background())
	if len(result.Findings) != 1 || result.Findings[0].Severity != "high" || result.Findings[0].ExploitChain != "ipc_or_deep_link_to_component_hijack" {
		t.Fatalf("external Intent forwarding lost its severity: %+v", result)
	}
}

func TestClipboardComponentLaunchRemainsHigh(t *testing.T) {
	p := NewProgram(DefaultConfig())
	addMethod(p, "Lapp/Input;", "open", "Landroid/content/ClipboardManager;Landroid/content/Context;", "V", true,
		"invoke-virtual {p0}, Landroid/content/ClipboardManager;->getPrimaryClip()Landroid/content/ClipData;",
		"move-result-object v0",
		"new-instance v1, Landroid/content/Intent;",
		"invoke-direct {v1}, Landroid/content/Intent;-><init>()V",
		"const-string v2, \"payload\"",
		"invoke-virtual {v1, v2, v0}, Landroid/content/Intent;->putExtra(Ljava/lang/String;Landroid/os/Parcelable;)Landroid/content/Intent;",
		"move-result-object v1",
		"invoke-virtual {p1, v1}, Landroid/content/Context;->startActivity(Landroid/content/Intent;)V", "return-void")
	result := p.Analyze(context.Background())
	if len(result.Findings) != 1 || result.Findings[0].Severity != "high" || len(result.Observations) != 0 || result.Findings[0].ExploitChain == "user_input_to_component_launch" {
		t.Fatalf("clipboard origin incorrectly treated as local UI: %+v", result)
	}
}

func TestUITextLaunchWithExplicitSelectorRemainsHigh(t *testing.T) {
	for _, selector := range []string{
		"new-instance v1, Landroid/content/Intent;\ninvoke-direct {v1}, Landroid/content/Intent;-><init>()V\nconst-string v3, \"app.other\"\ninvoke-virtual {v1, v3, v0}, Landroid/content/Intent;->setClassName(Ljava/lang/String;Ljava/lang/String;)Landroid/content/Intent;",
		"const/4 v2, 0x0\ninvoke-static {v0, v2}, Landroid/content/Intent;->parseUri(Ljava/lang/String;I)Landroid/content/Intent;\nmove-result-object v1",
	} {
		p := NewProgram(DefaultConfig())
		body := []string{
			"invoke-virtual {p0}, Landroid/widget/EditText;->getText()Landroid/text/Editable;",
			"move-result-object v0",
			"invoke-virtual {v0}, Ljava/lang/Object;->toString()Ljava/lang/String;",
			"move-result-object v0",
		}
		body = append(body, strings.Split(selector, "\n")...)
		body = append(body, "const-string v2, \"user_query\"",
			"invoke-virtual {v1, v2, v0}, Landroid/content/Intent;->putExtra(Ljava/lang/String;Ljava/lang/CharSequence;)Landroid/content/Intent;",
			"move-result-object v1",
			"invoke-virtual {p1, v1}, Landroid/content/Context;->startActivity(Landroid/content/Intent;)V", "return-void")
		addMethod(p, "Lapp/Input;", "open", "Landroid/widget/EditText;Landroid/content/Context;", "V", true, body...)
		result := p.Analyze(context.Background())
		if len(result.Findings) != 1 || result.Findings[0].Severity != "high" || len(result.Observations) != 0 {
			t.Fatalf("explicit selector incorrectly downgraded: %+v", result)
		}
		found := false
		for _, step := range result.Findings[0].Path {
			found = found || step.Type == "component_selector"
		}
		if !found {
			t.Fatalf("selector evidence was not retained: %+v", result)
		}
	}
}

func TestLocalTextInputSourceRequiresAllMergedOrigins(t *testing.T) {
	edit := "Landroid/widget/EditText;->getText()Landroid/text/Editable;"
	for _, tc := range []struct {
		source string
		want   bool
	}{
		{edit, true},
		{"Landroid/widget/TextView;->getText()Ljava/lang/CharSequence;", true},
		{edit + " | " + edit, true},
		{edit + " | Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;", false},
		{edit + " | Landroid/content/ClipboardManager;->getPrimaryClip()Landroid/content/ClipData;", false},
		{"[unverified container origin] " + edit, false},
		{"", false},
	} {
		if got := IsLocalTextInputSource(tc.source); got != tc.want {
			t.Fatalf("IsLocalTextInputSource(%q)=%v want=%v", tc.source, got, tc.want)
		}
	}
}
