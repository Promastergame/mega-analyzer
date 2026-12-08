package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/dataflow"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestManifestPermissionInventoryHasSingleOwner(t *testing.T) {
	content := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app">
  <uses-permission android:name="android.permission.SEND_SMS"/>
  <uses-permission android:name="android.permission.SEND_SMS"/>
  <application/>
</manifest>`
	for _, threatFirst := range []bool{true, false} {
		ctx := createDetectorCtx("AndroidManifest.xml", []byte(content), types.FileTypeXML)
		analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(content)))
		threat := NewThreatIndicatorsDetector()
		if threatFirst {
			threat.Detect(ctx, analysis)
		}
		NewManifestInfoDetector().Detect(ctx, analysis)
		if !threatFirst {
			threat.Detect(ctx, analysis)
		}
		if fs := threat.GetAggregator().GetSignals().Files[ctx.Path]; fs == nil || !fs.Has(SignalPermissionSMS) {
			t.Fatal("deduplicating permission rows lost the APK-wide correlation signal")
		}
		var permissions []types.Match
		for _, m := range analysis.Matches {
			if m.Category == types.CategoryManifestPermission {
				permissions = append(permissions, m)
			}
		}
		if len(permissions) != 1 {
			t.Fatalf("threatFirst=%v: want one declaration, got %+v", threatFirst, permissions)
		}
		m := permissions[0]
		if m.Pattern != "android.permission.SEND_SMS" || m.Context != "Dangerous permission declaration" || m.Line != 2 || m.EvidenceType != "permission_declaration" {
			t.Fatalf("declaration lost classification or provenance: %+v", m)
		}
		f := typedFindingFromMatch(m, "")
		if f.Kind != finding.KindInventory || len(f.CWE) != 0 {
			t.Fatalf("permission declaration became a security incident: %+v", f)
		}
	}
}

func TestManifestComponentsHaveOneStructuredInventoryRow(t *testing.T) {
	content := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app">
  <uses-sdk android:targetSdkVersion="21"/>
  <application>
    <activity android:name=".Main" android:exported="true">
      <intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter>
    </activity>
    <receiver android:name=".Boot" android:exported="true">
      <intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter>
    </receiver>
    <receiver android:name=".Sms">
      <intent-filter><action android:name="android.provider.Telephony.SMS_RECEIVED"/></intent-filter>
    </receiver>
    <service android:name=".Protected" android:exported="true" android:permission="fixture.PRIVATE"/>
    <provider android:name=".Provider" android:exported="true"/>
  </application>
</manifest>`
	ctx := createDetectorCtx("AndroidManifest.xml", []byte(content), types.FileTypeXML)
	analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(content)))
	NewManifestInfoDetector().Detect(ctx, analysis)
	NewVulnManifestDetector().Detect(ctx, analysis)
	seen := map[string]int{}
	allRows := map[string]int{}
	for _, m := range analysis.Matches {
		allRows[m.Pattern]++
		if m.EvidenceType != "manifest_component" {
			continue
		}
		seen[m.Pattern]++
		if m.IsCritical || m.Severity != types.SeverityInfo || strings.Contains(m.Context, "CWE-") || strings.Contains(m.Context, "any app") {
			t.Fatalf("export alone was presented as an exploit: %+v", m)
		}
		f := typedFindingFromMatch(m, "")
		if f.Kind != finding.KindInventory || len(f.CWE) != 0 {
			t.Fatalf("export inventory became a vulnerability: %+v", f)
		}
		if m.Pattern == ".Main" && !strings.Contains(m.Context, "MAIN/LAUNCHER") {
			t.Fatalf("launcher purpose missing: %+v", m)
		}
		if (m.Pattern == ".Boot" || m.Pattern == ".Sms") && !strings.Contains(m.Context, "platform broadcast") {
			t.Fatalf("system broadcast restrictions missing: %+v", m)
		}
	}
	for _, name := range []string{".Main", ".Boot", ".Sms", ".Protected", ".Provider"} {
		if seen[name] != 1 || allRows[name] != 1 {
			t.Fatalf("component %s has %d structured rows and %d total rows; all=%+v", name, seen[name], allRows[name], analysis.Matches)
		}
	}
}

func TestManifestInventoryDoesNotSuppressProviderCodeVulnerability(t *testing.T) {
	matches := runAndroidSurface(t, `.class public Lfixture/Provider;
.super Landroid/content/ContentProvider;
.method public openFile(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;
    new-instance v0, Ljava/io/File;
    invoke-direct {v0, p1}, Ljava/io/File;-><init>(Ljava/lang/String;)V
    return-object v1
.end method`)
	if len(matches) != 1 || matches[0].Severity != types.SeverityHigh {
		t.Fatalf("provider traversal evidence lost: %+v", matches)
	}
	if f := typedFindingFromMatch(matches[0], ""); f.Kind != finding.KindVulnerability {
		t.Fatalf("code-level provider finding downgraded: %+v", f)
	}
}

func TestPrivateProviderDataFlowRequiresExplicitManifestEvidence(t *testing.T) {
	const method = "Lfixture/Provider;->openFile(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;"
	flow := types.DataFlowFinding{Category: dataflowPathTraversalCategory, Severity: "high", Confidence: 0.95,
		Source: method + " [IPC entry point]", Sink: "Landroid/os/ParcelFileDescriptor;->open(Ljava/io/File;I)Landroid/os/ParcelFileDescriptor;",
		Path: []types.DataFlowStep{{Type: "source", Method: method}}}
	for _, tc := range []struct{ value, context string }{
		{"false", privateProviderFlow}, {"true", ""}, {"@bool/provider_exported", ""},
	} {
		result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{
			"AndroidManifest.xml": {XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="fixture" xmlns:android="http://schemas.android.com/apk/res/android">
			<application><provider android:name=".Provider" android:exported="` + tc.value + `"/></application></manifest>`}},
		}}
		flow.InputContext = privateDataFlowContext(flow, nil, explicitlyPrivateProviders(result), nil, nil)
		if flow.InputContext != tc.context {
			t.Fatalf("exported=%s produced context %q, want %q", tc.value, flow.InputContext, tc.context)
		}
		want := finding.KindVulnerability
		if tc.context != "" {
			want = finding.KindInventory
		}
		if got := typedFindingFromDataFlow(flow, nil).Kind; got != want {
			t.Fatalf("exported=%s produced %s, want %s", tc.value, got, want)
		}
	}
}

func TestPrivateActivityIntentFlowIsNotExternalIPC(t *testing.T) {
	for _, category := range []string{"intent_redirection", "ssrf", "broadcast_interception"} {
		method := "Lfixture/ui/Private;->onNewIntent(Landroid/content/Intent;)V"
		flow := types.DataFlowFinding{Category: category, Label: uint64(dataflow.LabelIntent), Severity: "high", Confidence: .95,
			Source: "Landroid/content/Intent;->getParcelableExtra [source]", Sink: "fixture sink",
			Path: []types.DataFlowStep{{Type: "source", Method: method}}}
		components := map[string]struct{}{"fixture/ui/Private": {}}
		exported := map[string]struct{}{}
		got := privateDataFlowContext(flow, nil, nil, nil, exported, components)
		if got != privateLifecycleEntry {
			t.Errorf("private activity %s flow context=%q, want %q", category, got, privateLifecycleEntry)
		}
		exported["fixture.ui.Private"] = struct{}{}
		if got := privateDataFlowContext(flow, nil, nil, nil, exported, components); got != "" {
			t.Errorf("exported activity %s flow unexpectedly classified private: %q", category, got)
		}
	}
}

func TestPrivateServiceStartCommandIntentFlowIsNotExternalIPC(t *testing.T) {
	const className = "fixture.app.Coreampgxtgnoyh"
	const sourceMethod = "Lfixture/app/Coreampgxtgnoyh;->onStartCommand(Landroid/content/Intent;II)I"
	for _, tc := range []struct {
		name, exported, want string
	}{
		{"private service", "false", privateLifecycleEntry},
		{"exported service", "true", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{
				"AndroidManifest.xml": {XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="fixture.app" xmlns:android="http://schemas.android.com/apk/res/android"><application><service android:name=".Coreampgxtgnoyh" android:exported="` + tc.exported + `"/></application></manifest>`}},
			}}
			p := &Pipeline{result: result}
			components, exported := p.manifestComponentSets()
			if _, ok := components[strings.TrimPrefix(strings.TrimSuffix(sourceMethod[:strings.Index(sourceMethod, "->")], ";"), "L")]; !ok {
				t.Fatalf("manifest service %s was not normalized into component set: %+v", className, components)
			}
			for _, category := range []string{"broadcast_interception", "ssrf"} {
				flow := types.DataFlowFinding{Category: category, Label: uint64(dataflow.LabelIntent), Severity: "high", Confidence: .95,
					Source: "Landroid/content/Intent;->getParcelableExtra [source]", Sink: "fixture sink",
					Path: []types.DataFlowStep{{Type: "source", Method: sourceMethod}}}
				got := privateDataFlowContext(flow, nil, nil, nil, exported, components)
				if got != tc.want {
					t.Errorf("%s service %s context=%q, want %q (exported=%+v)", category, tc.name, got, tc.want, exported)
				}
			}
		})
	}
}

func TestPrivateRecoveredServiceUsesItsOwningAPKManifest(t *testing.T) {
	const sourceFile = "recovered_code/embedded-dex.dex#code/fixture/app/Coreampgxtgnoyh.smali"
	const sourceMethod = "Lfixture/app/Coreampgxtgnoyh;->onStartCommand(Landroid/content/Intent;II)I"
	for _, tc := range []struct {
		name, nestedExported, want string
	}{
		{"private nested service", "false", privateLifecycleEntry},
		{"exported nested service", "true", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := &types.AnalysisResult{
				TargetDir: ".",
				CodeRecovery: &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
					{Kind: "apk", SHA256: "embedded-apk", Metadata: map[string]string{"source_path": "assets/payload.apk"}},
					{Kind: "dex", SHA256: "embedded-dex", Metadata: map[string]string{"parent_sha256": "embedded-apk"}},
				}},
				Files: map[string]*types.FileAnalysis{
					"AndroidManifest.xml":                     {Path: "AndroidManifest.xml", XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="fixture.app" xmlns:android="http://schemas.android.com/apk/res/android"><application><service android:name=".Coreampgxtgnoyh" android:exported="true"/></application></manifest>`}},
					"assets/payload.apk!/AndroidManifest.xml": {Path: "assets/payload.apk!/AndroidManifest.xml", XMLData: &types.XMLAnalysis{ManifestSource: `<manifest package="fixture.app" xmlns:android="http://schemas.android.com/apk/res/android"><application><service android:name=".Coreampgxtgnoyh" android:exported="` + tc.nestedExported + `"/></application></manifest>`}},
					sourceFile: {Path: sourceFile, Hash: "embedded-dex", SmaliClass: &types.SmaliClass{Name: "fixture.app.Coreampgxtgnoyh"}},
				},
			}
			p := &Pipeline{result: result}
			fallbackComponents, fallbackExported := p.manifestComponentSets()
			flow := types.DataFlowFinding{
				Category: "ssrf", Label: uint64(dataflow.LabelIntent), Severity: "high", Confidence: .95,
				Source: "Landroid/content/Intent;->getParcelableExtra [source]", Sink: "fixture sink",
				Path: []types.DataFlowStep{{File: sourceFile, Type: "source", Method: sourceMethod}},
			}
			components, exported := componentSetsForDataFlow(result, flow, p.manifestComponentSetsByScope(), fallbackComponents, fallbackExported)
			if got := privateDataFlowContext(flow, result.Files, nil, nil, exported, components); got != tc.want {
				t.Fatalf("nested exported=%s produced context %q, want %q (components=%+v exported=%+v)", tc.nestedExported, got, tc.want, components, exported)
			}
		})
	}
}
