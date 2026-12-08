package pipeline

import (
	"fmt"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/rating"
	"mega-analyzer/pkg/internal/types"
)

func TestInstalledPackageObservationsMergeAPIProvenance(t *testing.T) {
	primary := finding.Location{File: "MobInfo.smali", Line: 40, Class: "app.MobInfo", Method: "apps"}
	secondary := finding.Location{File: "MobInfo.smali", Line: 80, Class: "app.MobInfo", Method: "lookup"}
	api := "invoke-virtual {v0, v1}, Landroid/content/pm/PackageManager;->getInstalledPackages(I)Ljava/util/List;"
	var items []finding.Finding
	for _, id := range []string{"privacy_installed_apps_scan", "bank_target_package_scan", installedPackagesRule} {
		item := finding.FromLegacy(finding.LegacyInput{RuleID: id, Detector: "json_rules", Kind: finding.KindInventory,
			Category: "privacy", Severity: "medium", Location: primary, EvidenceType: "rule_api_call", Evidence: api})
		if id != "privacy_installed_apps_scan" {
			item.Evidence = append(item.Evidence, finding.NewEvidence("rule_api_call", "getPackageInfo", "invoke-virtual {v0, v1}, Landroid/content/pm/PackageManager;->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;", secondary))
			item.Locations = append(item.Locations, secondary)
		}
		items = append(items, item)
	}
	merged := normalizeBehaviorObservations(items)
	if len(merged) != 1 {
		t.Fatalf("one API site became %d observations", len(merged))
	}
	item := merged[0]
	if item.RuleID != installedPackagesRule || item.Category != string(types.CategoryInstalledAppsObservation) ||
		item.Severity != "info" || item.Kind != finding.KindInventory || item.Occurrences != 1 || len(item.Provenance) != 3 ||
		len(item.Evidence) != 2 || item.Locations[0] != primary || len(item.Locations) != 2 || len(item.CWE) != 0 {
		t.Fatalf("merged enumeration lost neutral classification or evidence: %+v", item)
	}
	if !strings.Contains(item.Evidence[1].Description, "Secondary API context") {
		t.Fatal("package lookup was promoted to an independent targeting finding")
	}
	refreshed := normalizeBehaviorObservations(append(merged, items...))
	if len(refreshed) != 1 || refreshed[0].Occurrences != 1 || len(refreshed[0].Provenance) != 3 {
		t.Fatal("refresh resurrected legacy enumeration duplicates")
	}
	other := items[0]
	other.Evidence = append([]finding.Evidence(nil), other.Evidence...)
	other.Evidence[0].Location.File = "Other.smali"
	other.Locations = []finding.Location{other.Evidence[0].Location}
	if len(normalizeBehaviorObservations(append(items, other))) != 2 {
		t.Fatal("distinct enumeration API sites were collapsed by rule ID")
	}
}

func TestExactSMSReceiverDeclarationSupersedesPermissionProfile(t *testing.T) {
	var items []finding.Finding
	for _, id := range []string{"manifest.sms_boot_receiver_declarations", "manifest.permission_profile.sms_boot_internet", "perm_receive_sms"} {
		items = append(items, finding.FromLegacy(finding.LegacyInput{RuleID: id, Kind: finding.KindInventory, Severity: "info", Location: finding.Location{File: "AndroidManifest.xml"}}))
	}
	items = normalizeBehaviorObservations(items)
	if len(items) != 2 {
		t.Fatalf("coarse SMS profile duplicated exact component observation: %+v", items)
	}
	for _, item := range items {
		if item.RuleID == "manifest.permission_profile.sms_boot_internet" {
			t.Fatal("coarse permission profile survived exact declarations")
		}
	}
}

func devicePostFixture(t *testing.T) *types.AnalysisResult {
	t.Helper()
	r := types.NewAnalysisResult("fixture.apk")
	for path, source := range map[string]string{
		"Id.smali": `.class public Lapp/Id;
.super Ljava/lang/Object;
.method public value()Ljava/lang/String;
    invoke-virtual {v0}, Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;
    move-result-object v1
    return-object v1
.end method`,
		"Net.smali": `.class public Lapp/Net;
.super Ljava/lang/Object;
.method public send(Ljava/lang/String;)V
    const-string v1, "POST"
    invoke-virtual {v0, v1}, Ljava/net/HttpURLConnection;->setRequestMethod(Ljava/lang/String;)V
    invoke-virtual {v0}, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;
    move-result-object v2
    invoke-virtual {v2, v3}, Ljava/io/OutputStream;->write([B)V
    return-void
.end method`,
		"Main.smali": `.class public Lapp/Main;
.super Ljava/lang/Object;
.method public tick()V
    invoke-virtual {v0}, Lapp/Id;->value()Ljava/lang/String;
    move-result-object v4
    invoke-virtual {v1, v4}, Lapp/Net;->send(Ljava/lang/String;)V
    return-void
.end method`,
	} {
		class := parseCryptoFixture(t, source)
		r.Files[path] = &types.FileAnalysis{Path: path, Type: types.FileTypeSmali, SmaliClass: class, IsAppCode: true}
	}
	return r
}

func TestIdentifierJSONOperandFollowsRegisterMove(t *testing.T) {
	const body = `.class public Lapp/Id;
.super Ljava/lang/Object;
.method public payload()V
    invoke-virtual/range {v20}, Lapp/Id;->identifier()Ljava/lang/String;
    move-result-object v20
    move-object/from16 v1, v20
    OPERATION
    invoke-virtual {v2, v3, v1}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;
    return-void
.end method`
	for _, tc := range []struct {
		op   string
		want bool
	}{
		{"nop", true},
		{`const-string v1, "replacement"`, false},
		{"if-eqz v0, :done\n    :done", false},
	} {
		class := parseCryptoFixture(t, strings.Replace(body, "OPERATION", tc.op, 1))
		method := &class.Methods[0]
		got := resultReachesLocalObjectArgument(method, method.Invokes[0], method.Invokes[1], "v1")
		if got != tc.want {
			t.Errorf("%q: move flow = %t, want %t", tc.op, got, tc.want)
		}
	}
}

func TestDevicePostCandidateRequiresInvokesAndLocalArgumentContext(t *testing.T) {
	r := devicePostFixture(t)
	items := devicePostCandidates(r)
	if len(items) != 1 {
		t.Fatalf("concrete call context was lost: %+v", items)
	}
	item := items[0]
	if item.Kind != finding.KindInventory || item.Severity != "info" || len(item.CWE) != 0 ||
		item.Explanation == nil || item.Explanation.Status != "candidate" || len(item.Evidence) != 6 {
		t.Fatalf("candidate claimed a proven defect or lost evidence: %+v", item)
	}
	r.Findings = items
	if rating.ComputeResultProfile(r).OverallScore != 0 {
		t.Fatal("structural candidate raised global risk")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*types.AnalysisResult)
	}{
		{"unrelated calls", func(r *types.AnalysisResult) { r.Files["Main.smali"].SmaliClass.Methods = nil }},
		{"string-only identifier", func(r *types.AnalysisResult) { r.Files["Id.smali"].SmaliClass.Methods[0].Invokes = nil }},
		{"local output only", func(r *types.AnalysisResult) {
			m := &r.Files["Net.smali"].SmaliClass.Methods[0]
			m.Invokes = m.Invokes[2:]
		}},
		{"separate connection", func(r *types.AnalysisResult) {
			r.Files["Net.smali"].SmaliClass.Methods[0].Invokes[1].Registers[0] = "v9"
		}},
		{"local write beside network output", func(r *types.AnalysisResult) {
			r.Files["Net.smali"].SmaliClass.Methods[0].Invokes[2].Registers[0] = "v8"
		}},
		{"non-POST", func(r *types.AnalysisResult) {
			m := &r.Files["Net.smali"].SmaliClass.Methods[0]
			m.Instructions[0].Raw = `const-string v1, "GET"`
		}},
		{"independent argument", func(r *types.AnalysisResult) {
			r.Files["Main.smali"].SmaliClass.Methods[0].Invokes[1].Registers[1] = "v5"
		}},
		{"returned register overwritten", func(r *types.AnalysisResult) {
			m := &r.Files["Main.smali"].SmaliClass.Methods[0]
			line := m.Invokes[1].Line
			m.Invokes[1].Line++
			for i := range m.Instructions {
				if m.Instructions[i].Line >= line {
					m.Instructions[i].Line++
				}
			}
			overwrite := types.Instruction{SourceLocation: types.SourceLocation{Line: line}, Opcode: "const/4", Raw: "const/4 v4, 0"}
			m.Instructions = append(m.Instructions[:2], append([]types.Instruction{overwrite}, m.Instructions[2:]...)...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := devicePostFixture(t)
			tc.mutate(r)
			if got := devicePostCandidates(r); len(got) != 0 {
				t.Fatalf("unrelated or string-only evidence created a candidate: %+v", got)
			}
		})
	}
}

func TestRuntimePayloadEvidenceRecordsOperationsWithoutOriginClaim(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	class := parseCryptoFixture(t, `.class public Lapp/Shell;
.super Ljava/lang/Object;
.method public load()V
    invoke-direct {v0, v1, v2, v3, v4}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    const-string v1, "com.example.Payload"
    invoke-virtual {v0, v1}, Ldalvik/system/DexClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    move-result-object v1
    invoke-virtual {v1}, Ljava/lang/Class;->newInstance()Ljava/lang/Object;
    move-result-object v2
    invoke-virtual {v3, v2, v4}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    return-void
.end method`)
	r.Files["Shell.smali"] = &types.FileAnalysis{Path: "Shell.smali", SmaliClass: class}
	item := finding.FromLegacy(finding.LegacyInput{RuleID: "dropper_reflection_loading", Kind: finding.KindMalware, Severity: "high",
		Location: finding.Location{File: "Shell.smali", Method: "load"}})
	item.Explanation = &finding.Explanation{Status: "heuristic", Summary: "Loader API context"}
	items := []finding.Finding{item}
	enrichRuntimePayloadEvidence(r, items)
	if len(items[0].Evidence) != 4 || len(items[0].Explanation.Conditions) != 1 ||
		!strings.Contains(items[0].Explanation.Conditions[0], "com.example.Payload") || len(item.Explanation.Conditions) != 0 {
		t.Fatal("concrete payload operations were lost, or enrichment mutated the original rule explanation")
	}
	if !strings.Contains(items[0].Explanation.Limitations[0], "do not establish a downloaded origin") {
		t.Fatal("static loading operations were promoted to an origin/execution claim")
	}
}

func TestDevicePostRequiresForwardUnmodifiedConnectionReceiver(t *testing.T) {
	for _, tc := range []struct {
		name, calls string
		want        int
	}{
		{"forward same connection", `
    const-string v1, "POST"
    invoke-virtual {v0, v1}, Ljava/net/HttpURLConnection;->setRequestMethod(Ljava/lang/String;)V
    invoke-virtual {v0}, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;
    move-result-object v2`, 1},
		{"output before POST", `
    invoke-virtual {v0}, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;
    move-result-object v2
    const-string v1, "POST"
    invoke-virtual {v0, v1}, Ljava/net/HttpURLConnection;->setRequestMethod(Ljava/lang/String;)V`, 0},
		{"receiver reassigned between calls", `
    const-string v1, "POST"
    invoke-virtual {v0, v1}, Ljava/net/HttpURLConnection;->setRequestMethod(Ljava/lang/String;)V
    move-object v0, v8
    invoke-virtual {v0}, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;
    move-result-object v2`, 0},
		{"unresolved branch between calls", `
    const-string v1, "POST"
    invoke-virtual {v0, v1}, Ljava/net/HttpURLConnection;->setRequestMethod(Ljava/lang/String;)V
    if-eqz v8, :next
    :next
    invoke-virtual {v0}, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;
    move-result-object v2`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := devicePostFixture(t)
			class := parseCryptoFixture(t, `.class public Lapp/Net;
.super Ljava/lang/Object;
.method public send(Ljava/lang/String;)V`+tc.calls+`
    invoke-virtual {v2, v3}, Ljava/io/OutputStream;->write([B)V
    return-void
.end method`)
			r.Files["Net.smali"].SmaliClass = class
			if got := devicePostCandidates(r); len(got) != tc.want {
				t.Fatalf("POST/output receiver interval produced %d candidates, want %d", len(got), tc.want)
			}
		})
	}
}

func TestDevicePostCandidateBoundsEndpointPairsAndAncestorExpansion(t *testing.T) {
	r := devicePostFixture(t)
	idClass := r.Files["Id.smali"].SmaliClass
	netClass := r.Files["Net.smali"].SmaliClass
	idTemplate, netTemplate := idClass.Methods[0], netClass.Methods[0]
	idClass.Methods, netClass.Methods = nil, nil
	main := &r.Files["Main.smali"].SmaliClass.Methods[0]
	main.Invokes = nil
	for i := range 160 {
		idMethod, netMethod := idTemplate, netTemplate
		idMethod.Name, netMethod.Name = fmt.Sprintf("value%03d", i), fmt.Sprintf("send%03d", i)
		idClass.Methods = append(idClass.Methods, idMethod)
		netClass.Methods = append(netClass.Methods, netMethod)
		main.Invokes = append(main.Invokes,
			types.Invoke{SourceLocation: types.SourceLocation{Line: 4}, Type: types.InvokeVirtual, Class: "app.Id", Method: idMethod.Name, ReturnType: "Ljava/lang/String;", Registers: []string{"v0"}},
			types.Invoke{SourceLocation: types.SourceLocation{Line: 6}, Type: types.InvokeVirtual, Class: "app.Net", Method: netMethod.Name, Params: "Ljava/lang/String;", ReturnType: "V", Registers: []string{"v1", "v4"}})
	}
	var first, second devicePostWorkStats
	items := devicePostCandidatesWithStats(r, &first)
	again := devicePostCandidatesWithStats(r, &second)
	if first.sourceTerminals != 128 || first.postTerminals != 128 || first.pairEvaluations != 4096 || first != second || len(items) > 24 || len(items) != len(again) {
		t.Fatalf("adversarial method fanout escaped deterministic work limits: %+v / %+v; items=%d/%d", first, second, len(items), len(again))
	}
	for i := range items {
		if items[i].ID != again[i].ID {
			t.Fatal("bounded selection is not deterministic")
		}
	}
	parents := make(map[string][]devicePostEdge)
	for i := range 1000 {
		parents["endpoint"] = append(parents["endpoint"], devicePostEdge{from: fmt.Sprintf("caller%04d", i), to: "endpoint"})
	}
	routes := make(map[string][]devicePostRoute)
	devicePostAncestors("endpoint", parents, routes)
	if len(routes) != 256 {
		t.Fatalf("wide caller fanout escaped ancestor budget: %d routes", len(routes))
	}
}
