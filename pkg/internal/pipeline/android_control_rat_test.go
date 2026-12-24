package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func controlRATResult(t *testing.T, dispatcher, transport bool, roles ...string) *types.AnalysisResult {
	r := types.NewAnalysisResult("")
	if dispatcher {
		controlTestFile(t, r, "Dispatcher.smali", `.class public Lapp/NetworkCommandDispatcher$dispatch$1;
.super Ljava/lang/Object;
.method public invokeSuspend()V
invoke-virtual {v0}, Lapp/Dispatch;->run()V
return-void
.end method`)
	}
	if transport {
		controlTestFile(t, r, "Socket.smali", `.class public Lapp/Socket;
.super Ljava/lang/Object;
.method public send()V
invoke-interface {v0, v1}, Lokhttp3/WebSocket;->send(Ljava/lang/String;)Z
return-void
.end method`)
	}
	for i, role := range roles {
		class := map[string]string{"filesystem": "File", "device-control": "Unlock", "application-control": "App", "screen-control": "BlackScreen", "messaging": "SmsContacts", "media": "Media"}[role]
		controlTestFile(t, r, class+".smali", `.class public Lapp/`+class+`CommandHandler;
.super Ljava/lang/Object;
.method public act`+string(rune('A'+i))+`()V
invoke-virtual {v0}, Lapp/Action;->run()V
return-void
.end method`)
	}
	return r
}

func TestControlRATFindingNeedsDispatcherMultipleHandlersAndTransport(t *testing.T) {
	for _, tc := range []struct {
		name      string
		dispatch  bool
		transport bool
		roles     []string
		want      bool
	}{
		{"complete_remote_control", true, true, []string{"filesystem", "device-control", "application-control", "screen-control"}, true},
		{"no_dispatcher", false, true, []string{"filesystem", "device-control", "application-control", "screen-control"}, false},
		{"no_network_transport", true, false, []string{"filesystem", "device-control", "application-control", "screen-control"}, false},
		{"few_sensitive_handlers", true, true, []string{"filesystem", "device-control", "application-control"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := controlRATResult(t, tc.dispatch, tc.transport, tc.roles...)
			var got *finding.Finding
			for _, item := range androidControlRATFindings(r) {
				if item.RuleID == "android.rat.network_command_dispatcher" {
					copy := item
					got = &copy
				}
			}
			if (got != nil) != tc.want {
				t.Fatalf("finding=%+v want=%t", got, tc.want)
			}
			if got != nil && (got.Kind != finding.KindMalware || got.Severity != "high" || len(got.Evidence) < 6) {
				t.Fatalf("remote capability evidence/severity lost: %+v", got)
			}
		})
	}
}

func TestAccessibilitySettingRulesRequireResolvedClickAndSpecificTarget(t *testing.T) {
	r := types.NewAnalysisResult("")
	controlTestFile(t, r, "PermissionGranter.smali", `.class public Lapp/PermissionGranter;
.super Ljava/lang/Object;
.method public grant()V
const-string v0, "com.android.permissioncontroller:id/permission_allow_button"
const/16 v1, 0x10
invoke-virtual {v2,v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(I)Z
return-void
.end method`)
	controlTestFile(t, r, "OpenDevelopmentDelegate.smali", `.class public Lapp/OpenDevelopmentDelegate;
.super Ljava/lang/Object;
.method public open()V
const-string v0, "Wireless debugging"
const/16 v1, 0x10
invoke-virtual {v2,v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(I)Z
return-void
.end method`)
	items := controlTestRules(r)
	for _, id := range []string{"android.accessibility.permission_dialog_auto_approval", "android.control.wireless_debugging_accessibility_toggle"} {
		item, ok := items[id]
		if !ok || item.Kind != finding.KindMalware || item.Severity != "medium" || len(item.Evidence) < 2 {
			t.Fatalf("resolved, specifically targeted accessibility click was not surfaced for %s: %+v", id, item)
		}
	}

	// Generic accessibility traversal and a permission label without a
	// resolved ACTION_CLICK do not imply an automated grant.
	negative := types.NewAnalysisResult("")
	controlTestFile(t, negative, "PermissionGranter.smali", `.class public Lapp/PermissionGranter;
.super Ljava/lang/Object;
.method public inspect()V
const-string v0, "permission camera"
const/4 v1, 0x1
invoke-virtual {v2,v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(I)Z
return-void
.end method`)
	if _, ok := controlTestRules(negative)["android.accessibility.permission_dialog_auto_approval"]; ok {
		t.Fatal("unresolved non-click accessibility action became a permission approval finding")
	}
}

func TestAccessibilitySettingRulesFollowDirectSameClassClickHelper(t *testing.T) {
	r := types.NewAnalysisResult("")
	controlTestFile(t, r, "OpenDevelopmentDelegate.smali", `.class public Lapp/OpenDevelopmentDelegate;
.super Ljava/lang/Object;
.method public open()V
const-string v0, "Wireless debugging"
invoke-virtual {p0}, Lapp/OpenDevelopmentDelegate;->clickSetting()V
return-void
.end method
.method private clickSetting()V
const/16 v1, 0x10
invoke-virtual {v2,v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(I)Z
return-void
.end method`)
	item, ok := controlTestRules(r)["android.control.wireless_debugging_accessibility_toggle"]
	if !ok || item.Kind != finding.KindMalware || item.Severity != "medium" || len(item.Evidence) < 2 {
		t.Fatalf("label-to-click helper chain was not surfaced: %+v", item)
	}
	if len(item.Locations) < 2 || item.Locations[0].Method == item.Locations[1].Method {
		t.Fatalf("helper-split evidence locations were not retained: %+v", item.Locations)
	}

	// A label and an unrelated click method in one class are not enough; the
	// target-bearing method must directly invoke the action helper.
	unrelated := types.NewAnalysisResult("")
	controlTestFile(t, unrelated, "OpenDevelopmentDelegate.smali", `.class public Lapp/OpenDevelopmentDelegate;
.super Ljava/lang/Object;
.method public open()V
const-string v0, "Wireless debugging"
return-void
.end method
.method private clickSomethingElse()V
const/16 v1, 0x10
invoke-virtual {v2,v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(I)Z
return-void
.end method`)
	if _, ok := controlTestRules(unrelated)["android.control.wireless_debugging_accessibility_toggle"]; ok {
		t.Fatal("unrelated target label and click method were correlated")
	}
}

func TestRATAccessibilityAndWirelessDebuggingSummaryNeedsFullConjunction(t *testing.T) {
	addUIControls := func(t *testing.T, r *types.AnalysisResult, permission, wireless bool) {
		t.Helper()
		if permission {
			controlTestFile(t, r, "PermissionGranter.smali", `.class public Lapp/PermissionGranter;
.super Ljava/lang/Object;
.method public grant()V
const-string v0, "com.android.permissioncontroller:id/permission_allow_button"
const/16 v1, 0x10
invoke-virtual {v2,v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(I)Z
return-void
.end method`)
		}
		if wireless {
			controlTestFile(t, r, "OpenDevelopmentDelegate.smali", `.class public Lapp/OpenDevelopmentDelegate;
.super Ljava/lang/Object;
.method public open()V
const-string v0, "Wireless debugging"
const/16 v1, 0x10
invoke-virtual {v2,v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(I)Z
return-void
.end method`)
		}
	}
	hasCombined := func(r *types.AnalysisResult) bool {
		for _, item := range androidControlRATFindings(r) {
			if item.RuleID == "android.rat.accessibility_permission_and_wireless_adb" {
				if item.Kind != finding.KindMalware || item.Severity != "high" || len(item.Evidence) < 8 {
					t.Fatalf("combined finding lost severity or corroborating evidence: %+v", item)
				}
				return true
			}
		}
		return false
	}

	t.Run("remote channel with both resolved UI targets", func(t *testing.T) {
		r := controlRATResult(t, true, true, "filesystem", "device-control", "application-control", "screen-control")
		addUIControls(t, r, true, true)
		if !hasCombined(r) {
			t.Fatal("full remote-control and both accessibility UI paths should produce the combined finding")
		}
	})
	t.Run("standalone settings and permission utilities", func(t *testing.T) {
		r := controlRATResult(t, false, true, "filesystem", "device-control", "application-control", "screen-control")
		addUIControls(t, r, true, true)
		if hasCombined(r) {
			t.Fatal("accessibility utilities without a dispatcher must not become a high RAT finding")
		}
	})
	t.Run("missing either targeted UI action", func(t *testing.T) {
		for _, tc := range []struct{ permission, wireless bool }{{true, false}, {false, true}} {
			r := controlRATResult(t, true, true, "filesystem", "device-control", "application-control", "screen-control")
			addUIControls(t, r, tc.permission, tc.wireless)
			if hasCombined(r) {
				t.Fatalf("incomplete UI conjunction produced high finding: permission=%v wireless=%v", tc.permission, tc.wireless)
			}
		}
	})
}

func TestAccessibilityPermissionDeveloperWirelessSummaryRequiresThreeIndependentSignals(t *testing.T) {
	add := func(r *types.AnalysisResult, permission, developer, wireless bool) {
		if permission {
			controlTestFile(t, r, "PermissionGranter.smali", `.class public Lapp/PermissionGranter;
.super Ljava/lang/Object;
.method public monitorCamera()V
const-string v0, "camera permission"
invoke-virtual {v1}, Landroid/view/accessibility/AccessibilityNodeInfo;->findAccessibilityNodeInfosByText(Ljava/lang/String;)Ljava/util/List;
return-void
.end method`)
		}
		if developer {
			controlTestFile(t, r, "OpenDevelopmentDelegate.smali", `.class public Lapp/OpenDevelopmentDelegate;
.super Ljava/lang/Object;
.method public open()V
const-string v0, "Build number"
return-void
.end method`)
		}
		if wireless {
			controlTestFile(t, r, "handleWifiDebugNetworkDialog.smali", `.class public Lapp/handleWifiDebugNetworkDialog;
.super Ljava/lang/Object;
.method public allow()V
const-string v0, "android:id/button1"
const-string v1, "android:id/alwaysUse"
invoke-virtual {v2, v0}, Landroid/view/accessibility/AccessibilityNodeInfo;->findAccessibilityNodeInfosByViewId(Ljava/lang/String;)Ljava/util/List;
const/16 v3, 0x10
invoke-virtual {v2, v3}, Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(I)Z
return-void
.end method`)
		}
	}
	hasHigh := func(r *types.AnalysisResult) bool {
		for _, item := range androidControlRATFindings(r) {
			if item.RuleID == "android.rat.accessibility_permission_developer_wireless_adb" {
				if item.Severity != "high" || item.Kind != finding.KindMalware || len(item.Evidence) < 3 {
					t.Fatalf("summary lost severity or evidence: %+v", item)
				}
				return true
			}
		}
		return false
	}
	positive := types.NewAnalysisResult("")
	add(positive, true, true, true)
	if !hasHigh(positive) {
		t.Fatal("three independent app-owned accessibility behaviors should produce a high summary")
	}
	for _, tc := range []struct {
		name                            string
		permission, developer, wireless bool
	}{
		{"missing_permission", false, true, true},
		{"missing_developer_setup", true, false, true},
		{"missing_wireless_confirmation", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult("")
			add(r, tc.permission, tc.developer, tc.wireless)
			if hasHigh(r) {
				t.Fatalf("incomplete accessibility conjunction became high: %+v", r.Findings)
			}
		})
	}
}
