package pipeline

import (
	"archive/zip"
	"encoding/json"
	"io"
	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolishRealCorpusManifestAndUSSD(t *testing.T) {
	path := os.Getenv("MEGA_POLISH_REPORT")
	if path == "" {
		t.Skip("optional local static corpus")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var r types.AnalysisResult
	err = json.NewDecoder(f).Decode(&r)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	var apk types.RecoveredArtifact
	for _, a := range r.CodeRecovery.Artifacts {
		if a.Kind == "apk" {
			apk = a
			break
		}
	}
	z, err := zip.OpenReader(filepath.Join(filepath.Dir(path), "recovered_code", apk.SHA256+".apk"))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var manifest *axml.Manifest
	for _, file := range z.File {
		if file.Name != "AndroidManifest.xml" {
			continue
		}
		reader, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		manifest, err = axml.Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		break
	}
	if manifest == nil || manifest.InvalidAttributeNames == 0 {
		t.Fatal("attribute injection corpus not recognized")
	}
	services, ok := parseAndroidServiceDeclarations(manifest.XMLBytes)
	if !ok || len(services) == 0 {
		t.Fatal("safe manifest rendering still lost services")
	}
	manifestPath := apk.Metadata["source_path"] + "!/AndroidManifest.xml"
	fa := r.Files[manifestPath]
	if fa == nil {
		t.Fatal("recovered manifest file missing")
	}
	if fa.XMLData == nil {
		fa.XMLData = &types.XMLAnalysis{}
	}
	fa.XMLData.ManifestSource = string(manifest.XMLBytes)
	fa.XMLData.Permissions = manifest.Permissions
	ctx := buildRuleContext(&r)
	if !ctx.Facts[linkedUSSDForwardingFact] {
		t.Fatal("R8/coroutine USSD chain was not linked")
	}
	fired := false
	for _, res := range triageBankingEngine(t).EvaluateGlobalRules(ctx) {
		fired = fired || res.RuleID == "bank_ussd_call_forwarding"
	}
	if !fired {
		t.Fatal("banking USSD rule did not fire with recovered manifest permissions")
	}
	serviceContext := newAndroidServiceContext(&r)
	count := 0
	for path, file := range r.Files {
		if !strings.HasSuffix(path, "/MyNotificationListener.smali") && !strings.HasSuffix(path, "/SyncForegroundService.smali") {
			continue
		}
		item := finding.Finding{Kind: finding.KindInventory, Locations: []finding.Location{{File: path}}}
		serviceContext.annotate(&item, file.SmaliClass.Name)
		if item.Explanation == nil || !strings.Contains(strings.Join(item.Explanation.Conditions, " "), "recovered container manifest") {
			t.Fatalf("wrong manifest scope: %+v", item.Explanation)
		}
		count++
	}
	if count != 2 {
		t.Fatalf("expected both recovered services, found %d", count)
	}
	t.Logf("package=%s services=%d invalid-name count=%d; linked USSD rule confirmed", manifest.Package, len(services), manifest.InvalidAttributeNames)
	r.StaticReachability = buildManifestReachability(&r)
	annotateReachability(&r)
	for _, item := range r.Findings {
		if item.RuleID != "bank_2fa_sms_forward" {
			continue
		}
		if item.Reachability == nil || item.Reachability.Status != "reachable_static" || !strings.Contains(strings.Join(item.Reachability.Path, " "), "handleInlineOutbox") {
			t.Fatalf("reachable SMS call not linked: %+v", item.Reachability)
		}
		if item.Explanation.Status == "proven_static_flow" {
			t.Fatal("call reachability was misrepresented as a data flow")
		}
		for _, step := range item.Reachability.Path {
			if strings.Contains(step, "::sendSmsWithConfirmation(") {
				t.Fatal("invented caller edge into unused helper")
			}
		}
		t.Logf("reachable SMS API witness: %v", item.Reachability.Path)
	}
}
