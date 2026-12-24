package pipeline

import (
	"os"
	"path/filepath"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestRecoveredReceiverRequiresExactClassAndCallback(t *testing.T) {
	root := t.TempDir()
	manifest := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.test">
<application>
<receiver android:name=".Boot"><intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter></receiver>
<receiver android:name=".Sms"><intent-filter><action android:name="android.provider.Telephony.SMS_RECEIVED"/></intent-filter></receiver>
</application></manifest>`
	if err := os.WriteFile(filepath.Join(root, "AndroidManifest.xml"), []byte(manifest), 0600); err != nil {
		t.Fatal(err)
	}
	method := types.SmaliMethod{Name: "onReceive", Params: "Landroid/content/Context;Landroid/content/Intent;", ReturnType: "V"}
	method.LineStart = 17
	overload := method
	overload.Params = ""
	index := &embeddedCodeIndex{source: "recovered_code/test.dex", classes: []embeddedCodeClass{
		{class: &types.SmaliClass{Name: "Lorg/test/Boot;", Methods: []types.SmaliMethod{overload, method}}},
		{class: &types.SmaliClass{Name: "Lorg/other/Sms;", Methods: []types.SmaliMethod{method}}},
	}}
	p := Pipeline{result: types.NewAnalysisResult(root)}
	p.recordRecoveredComponents(index, rootComponentIndex(root))
	if len(p.result.RuleMatches) != 1 {
		t.Fatalf("unexpected matches: %d", len(p.result.RuleMatches))
	}
	m := p.result.RuleMatches[0]
	if m.Metadata["finding_kind"] != "inventory" || m.Score != 0 || len(m.Evidence) != 4 {
		t.Fatalf("unexpected evidence: %+v", m)
	}
	if m.Evidence[0].Location.Line != 3 || m.Evidence[2].Snippet != "android.intent.action.BOOT_COMPLETED" || m.Evidence[3].Location.Line != 17 {
		t.Fatalf("callback linked to the wrong declaration: %+v", m.Evidence)
	}

	p.stats = &PipelineStats{}
	for _, unit := range index.classes {
		p.collectResult(&types.FileAnalysis{SmaliClass: unit.class})
	}
	missing := unresolvedManifestComponents(p.analyzedClasses, rootComponentIndex(root))
	if len(missing) != 1 || missing[0].Class != "org.test.Sms" || missing[0].Line != 4 {
		t.Fatalf("class coverage must include definitions without matches: %+v", missing)
	}
}

func TestNestedManifestComponentDotMatchesConfirmedDEXDollarClass(t *testing.T) {
	classes := map[string]struct{}{
		"androidx.work.impl.utils.ForceStopRunnable$BroadcastReceiver":                   {},
		"androidx.work.impl.background.constraints.ConstraintProxy$BatteryChargingProxy": {},
	}
	declared := map[string][]declaredComponent{
		"androidx.work.impl.utils.ForceStopRunnable.BroadcastReceiver":                   {{kind: "receiver", line: 12}},
		"androidx.work.impl.background.constraints.ConstraintProxy.BatteryChargingProxy": {{kind: "receiver", line: 15}},
		"androidx.work.impl.utils.ForceStopRunnable$MissingReceiver":                     {{kind: "receiver", line: 18}},
	}
	missing := unresolvedManifestComponents(classes, declared)
	if len(missing) != 1 || missing[0].Class != "androidx.work.impl.utils.ForceStopRunnable$MissingReceiver" {
		t.Fatalf("nested classes confirmed by DEX should not be unresolved; real absence stays visible: %+v", missing)
	}
	if got := declaredComponentsForClass(declared, "androidx.work.impl.utils.ForceStopRunnable$BroadcastReceiver"); len(got) != 1 || got[0].line != 12 {
		t.Fatalf("manifest declaration did not correlate to recovered binary class spelling: %+v", got)
	}
}
