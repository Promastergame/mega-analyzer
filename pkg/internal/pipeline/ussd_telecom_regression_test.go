package pipeline

import (
	"fmt"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/types"
)

const telecomCallBody = `    const-string v2, "tel"
    const/4 v1, 0
    invoke-static {v2, p1, v1}, Landroid/net/Uri;->fromParts(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Landroid/net/Uri;
    move-result-object v4
    new-instance v1, Landroid/os/Bundle;
    invoke-direct {v1}, Landroid/os/Bundle;-><init>()V
    invoke-virtual {v0, v4, v1}, Landroid/telecom/TelecomManager;->placeCall(Landroid/net/Uri;Landroid/os/Bundle;)V`

func telecomRegressionClass(t *testing.T, owner, code, callBody string, linked bool) *types.SmaliClass {
	t.Helper()
	link := ""
	if linked {
		link = fmt.Sprintf(`    invoke-direct {p0}, L%s;->getActivationCode()Ljava/lang/String;
    move-result-object v0
    invoke-direct {p0, v0}, L%s;->placeCall(Ljava/lang/String;)V`, owner, owner)
	}
	source := fmt.Sprintf(`.class public L%s;
.super Ljava/lang/Object;
.method private getActivationCode()Ljava/lang/String;
    .locals 1
    const-string v0, %q
    return-object v0
.end method
.method private placeCall(Ljava/lang/String;)V
    .locals 5
%s
    return-void
.end method
.method public forwardCall()V
    .locals 1
%s
    return-void
.end method`, owner, code, callBody, link)
	sp := parser.NewSmaliParser(source)
	class, err := sp.Parse()
	if err != nil {
		t.Fatal(err)
	}
	for i := range class.Methods {
		m := &class.Methods[i]
		m.Body = sp.Lines()[m.LineStart-1 : m.LineEnd]
	}
	return class
}

func TestUSSDForwardingTelecomRequiresLinkedActivationAndResolvedTelURI(t *testing.T) {
	for _, tc := range []struct {
		name, code, body string
		linked, want     bool
	}{
		{"jio_activation", "*403*12345", telecomCallBody, true, true},
		{"double_star_activation", "**21*12345#", telecomCallBody, true, true},
		{"single_star_activation", "*21*12345#", telecomCallBody, true, true},
		{"unreachable_forwarding_activation", "**62*12345#", telecomCallBody, true, true},
		{"ordinary_telecom_call", "+1234567890", telecomCallBody, true, false},
		{"status_code_only", "*#21#", telecomCallBody, true, false},
		{"unlinked_same_class_helpers", "**21*12345#", telecomCallBody, false, false},
		{"non_tel_scheme", "**21*12345#", strings.Replace(telecomCallBody, `"tel"`, `"https"`, 1), true, false},
		{"unresolved_scheme", "**21*12345#", strings.Replace(telecomCallBody, `const-string v2, "tel"`, `move-object v2, p1`, 1), true, false},
		{"tel_uri_not_sink_argument", "**21*12345#", strings.Replace(telecomCallBody, `{v0, v4, v1}`, `{v0, p1, v1}`, 1), true, false},
		{"uri_register_overwritten", "**21*12345#", strings.Replace(telecomCallBody, `new-instance v1`, "const/4 v4, 0\n    new-instance v1", 1), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult("")
			path := "classes6.dex!/smali/app/Forwarder.smali"
			r.Files[path] = &types.FileAnalysis{Path: path, IsAppCode: true, SmaliClass: telecomRegressionClass(t, "app/Forwarder", tc.code, tc.body, tc.linked)}
			ctx := newSourceRuleContext()
			appendUSSDForwardingFacts(ctx, r)
			if got := ctx.Facts[linkedUSSDForwardingFact]; got != tc.want {
				t.Fatalf("linked=%v want=%v sources=%+v", got, tc.want, ctx.Sources)
			}
			if tc.want && !strings.Contains(ctx.Sources["fact"][linkedUSSDForwardingFact].Snippet, "TelecomManager.placeCall with a resolved tel: URI") {
				t.Fatalf("Telecom sink evidence missing: %+v", ctx.Sources)
			}
		})
	}
}

func TestUSSDForwardingTelecomDoesNotBorrowAnotherStageOrHelper(t *testing.T) {
	for _, tc := range []struct {
		name, sourcePath, sinkPath, sinkOwner string
		want                                  bool
	}{
		{"sibling_dex", "classes.dex!/smali/app/Forwarder.smali", "classes63.dex!/smali/app/Forwarder.smali", "app/Forwarder", true},
		{"embedded_duplicate_class", "classes.dex!/smali/app/Forwarder.smali", "assets/child.apk!/classes.dex!/smali/app/Forwarder.smali", "app/Forwarder", false},
		{"other_recovered_stage", "first.dex#code/app/Forwarder.smali", "second.dex#code/app/Forwarder.smali", "app/Forwarder", false},
		{"unrelated_helper_class", "classes.dex!/smali/app/Forwarder.smali", "classes63.dex!/smali/app/Other.smali", "app/Other", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult("")
			source := telecomRegressionClass(t, "app/Forwarder", "*403*12345", "", true)
			source.Methods = []types.SmaliMethod{source.Methods[0], source.Methods[2]}
			sink := telecomRegressionClass(t, tc.sinkOwner, "ordinary", telecomCallBody, false)
			sink.Methods = []types.SmaliMethod{sink.Methods[1]}
			r.Files[tc.sourcePath] = &types.FileAnalysis{Path: tc.sourcePath, IsAppCode: true, SmaliClass: source}
			r.Files[tc.sinkPath] = &types.FileAnalysis{Path: tc.sinkPath, IsAppCode: true, SmaliClass: sink}
			ctx := newSourceRuleContext()
			appendUSSDForwardingFacts(ctx, r)
			if got := ctx.Facts[linkedUSSDForwardingFact]; got != tc.want {
				t.Fatalf("linked=%v want=%v sources=%+v", got, tc.want, ctx.Sources)
			}
		})
	}
}

func TestUSSDForwardingTelecomSinkAcceptsUriParseAndMove(t *testing.T) {
	class := telecomRegressionClass(t, "app/Forwarder", "*403*12345", `    const-string v2, "tel:*403*12345"
    invoke-static {v2}, Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;
    move-result-object v4
    move-object v3, v4
    invoke-virtual {v0, v3, v1}, Landroid/telecom/TelecomManager;->placeCall(Landroid/net/Uri;Landroid/os/Bundle;)V`, true)
	if _, ok := forwardingTelecomTelSink(&class.Methods[1]); !ok {
		t.Fatal("resolved tel Uri.parse/move-object path not recognized")
	}
}
