package pipeline

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/rules"
)

func TestDispatchedC2PromotionUpdatesReportMetadata(t *testing.T) {
	for _, tc := range []struct {
		rule, channel, oldTitle string
	}{
		{"bank_c2_firebase", "Firebase", "Firebase message handling APIs"},
		{"c2_websocket", "WebSocket", "WebSocket with network and boot declarations"},
		{"bank_c2_websocket_realtime", "WebSocket", "WebSocket with accessibility and network declarations"},
	} {
		for _, linked := range []bool{true, false} {
			t.Run(tc.rule+"/linked="+map[bool]string{true: "true", false: "false"}[linked], func(t *testing.T) {
				r := dispatchRegressionResult(t)
				if tc.channel == "Firebase" {
					file := bankingDispatchFixture(t, r, "Messaging.smali", bankingDispatchFCM)
					if !linked {
						file.SmaliClass.Methods[0].Invokes[2].Method = "getDefault"
					}
				} else {
					bankingDispatchFixture(t, r, "Listener.smali", `.class public Lapp/Listener;
.super Lokhttp3/WebSocketListener;
.method public onMessage(Lokhttp3/WebSocket;Ljava/lang/String;)V
 .locals 2
 invoke-virtual {v0,v1}, Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;)V
 invoke-virtual {v0}, Lapp/Network;->upload()V
 return-void
.end method`)
					file := bankingDispatchFixture(t, r, "Socket.smali", `.class public Lapp/Socket;
.super Ljava/lang/Object;
.method public connect()V
 .locals 3
 new-instance v0, Lapp/Listener;
 invoke-direct {v0}, Lapp/Listener;-><init>()V
 invoke-virtual {v1,v2,v0}, Lokhttp3/OkHttpClient;->newWebSocket(Lokhttp3/Request;Lokhttp3/WebSocketListener;)Lokhttp3/WebSocket;
 return-void
.end method`)
					if !linked {
						file.SmaliClass.Methods[0].Invokes[1].Registers[2] = "v2"
					}
				}
				originalTags := []string{strings.ToLower(tc.channel), "api_observation", "c2"}
				base := rules.RuleEvaluationResult{
					RuleID: tc.rule, RuleName: tc.oldTitle, Severity: "info", FindingKind: "inventory",
					Message: "Command dispatch is not established.", Tags: slices.Clone(originalTags),
				}
				got := promoteDispatchedC2Rules([]rules.RuleEvaluationResult{base}, r)[0]
				if !reflect.DeepEqual(base.Tags, originalTags) {
					t.Fatalf("promotion mutated the source rule tags: %v", base.Tags)
				}
				if !linked {
					if !reflect.DeepEqual(got, base) {
						t.Fatalf("unconnected transport changed its observation metadata: %+v", got)
					}
					return
				}
				if got.Severity != "high" || got.Score != 80 || got.FindingKind != "malware" {
					t.Fatalf("linked command path was not promoted: %+v", got)
				}
				if got.RuleName == tc.oldTitle || !strings.Contains(got.RuleName, tc.channel) || !strings.Contains(got.RuleName, "SMS/USSD") {
					t.Fatalf("linked command path retained an observation title: %q", got.RuleName)
				}
				if slices.Contains(got.Tags, "api_observation") || !slices.Contains(got.Tags, "c2") || !slices.Contains(got.Tags, "remote_control") || !slices.Contains(got.Tags, strings.ToLower(tc.channel)) {
					t.Fatalf("linked command path has inconsistent tags: %v", got.Tags)
				}
				if strings.Contains(got.Message, base.Message) {
					t.Fatalf("promoted description still denies command dispatch: %q", got.Message)
				}
				match := buildRuleMatch(got)
				if match.Text != got.RuleName || match.Metadata["rule_name"] != got.RuleName || strings.Contains(match.Metadata["tags"], "api_observation") || match.Explanation.Status != "heuristic" {
					t.Fatalf("report metadata did not reflect promotion: %+v", match)
				}
			})
		}
	}
}
