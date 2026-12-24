package apkid

import (
	"context"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
)

func TestBuildProbeRequiresMethodComparison(t *testing.T) {
	method := `.method public static isEmulator()Z
    .registers 3
    sget-object v0, Landroid/os/Build;->FINGERPRINT:Ljava/lang/String;
    const-string v1, "generic"
    invoke-virtual {v0, v1}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
    move-result v0
    if-eqz v0, :end
    const/4 v0, 0x1
    return v0
    :end
    const/4 v0, 0x0
    return v0
.end method
`
	engine := newRuleEngine(allRules)
	for _, tc := range []struct {
		name, source string
		want         bool
	}{
		{"compared", method, true},
		{"read_only", strings.ReplaceAll(method, "invoke-virtual {v0, v1}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z", "nop"), false},
		{"no_branch", strings.ReplaceAll(method, "if-eqz v0, :end", "nop"), false},
		{"unrelated_registers", strings.ReplaceAll(method, "{v0, v1}", "{v2, v1}"), false},
		{"overwritten_field", strings.ReplaceAll(method, "    const-string v1", "    const-string v0, \"device\"\n    const-string v1"), false},
		{"range_invoke", strings.ReplaceAll(method, "invoke-virtual {v0, v1}", "invoke-virtual/range {v0 .. v1}"), true},
		{"normalized_build_field", strings.ReplaceAll(method, `    const-string v1, "generic"`, "    invoke-virtual {v0}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;\n    move-result-object v0\n    const-string v1, \"generic\""), true},
		{"copied_boolean", strings.ReplaceAll(method, "    if-eqz v0, :end", "    move v2, v0\n    if-eqz v2, :end"), true},
		{"unrelated_methods", ".method public read()V\n sget-object v0, Landroid/os/Build;->FINGERPRINT:Ljava/lang/String;\n.end method\n" + strings.ReplaceAll(method, "Landroid/os/Build;->FINGERPRINT:Ljava/lang/String;", "Lapp/Device;->name:Ljava/lang/String;"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := engine.EvalFile(allRules, "smali", "Probe.smali", []byte(tc.source), nil)
			hits = filterBuildProbeMatches(context.Background(), hits, "smali", []byte(tc.source))
			found := false
			for _, hit := range hits {
				found = found || hit.Rule.ID == "anti_vm.build_fingerprint"
			}
			if found != tc.want {
				t.Fatalf("Build probe hit = %v, want %v", found, tc.want)
			}
		})
	}
}

func TestScanBuildProbeUsesRealDEXInstructions(t *testing.T) {
	source := `.class public Lapp/Probe;
.super Ljava/lang/Object;
.method public static isEmulator()Z
.registers 2
sget-object v0, Landroid/os/Build;->FINGERPRINT:Ljava/lang/String;
invoke-virtual {v0}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;
move-result-object v0
const-string v1, "generic"
invoke-virtual {v0, v1}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
move-result v0
return v0
.end method
`
	dex, _, err := apkloader.AssembleSmaliText("Probe.smali", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	apk := writeFakeAPK(t, map[string][]byte{"classes.dex": dex})
	report, err := Scan(apk)
	if err != nil {
		t.Fatal(err)
	}
	mustHaveID(t, report, "anti_vm.build_fingerprint")
	for _, match := range report.Matches {
		if match.ID == "anti_vm.build_fingerprint" && !strings.Contains(match.Evidence, "isEmulator()Z") {
			t.Fatalf("DEX instruction evidence missing: %+v", match)
		}
	}
}

func TestSDKBuildComparisonRemainsExplainedInventory(t *testing.T) {
	source := `.class public Lcom/google/android/gms/DeviceProbe;
.super Ljava/lang/Object;
.method public static check()Z
.locals 2
sget-object v0, Landroid/os/Build;->FINGERPRINT:Ljava/lang/String;
const-string v1, "generic"
invoke-virtual {v0, v1}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
move-result v0
return v0
.end method
`
	engine := newRuleEngine(allRules)
	hits := filterBuildProbeMatches(context.Background(), engine.EvalFile(allRules, "smali", "Probe.smali", []byte(source), nil), "smali", []byte(source))
	for _, hit := range hits {
		if hit.Rule.ID == "anti_vm.build_fingerprint" {
			if hit.ObservationReason == "" || !strings.Contains(hit.Evidence, "Lcom/google/android/gms/DeviceProbe;") {
				t.Fatalf("SDK check needs attribution: %+v", hit)
			}
			return
		}
	}
	t.Fatal("SDK observation lost")
}
