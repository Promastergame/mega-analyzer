package pipeline

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/types"
)

func compileEmbeddedResourceFixture(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("AndroidManifest.xml", `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="ced.rfxtl9.au"><application android:label="@string/app_name"/></manifest>`)
	write("res/values/strings.xml", `<resources><string name="app_name">AU Bank</string><string name="firebase_url">https://brothernb-58e73-default-rtdb.firebaseio.com/clients</string></resources>`)
	compiled, err := axml.CompileResourceDirectory(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return compiled.Binary["resources.arsc"]
}

func TestEmbeddedResourceStringsAreRecoveredAndScannedWithStageProvenance(t *testing.T) {
	arsc := compileEmbeddedResourceFixture(t)
	table, textXML, err := embeddedResourceStringsXML(arsc)
	if err != nil {
		t.Fatalf("decode embedded ARSC strings: %v", err)
	}
	if got := table.ResolveByName("string", "app_name"); got != "AU Bank" {
		t.Fatalf("nested app label resource = %q", got)
	}
	if !strings.Contains(string(textXML), "AU Bank") || !strings.Contains(string(textXML), "brothernb-58e73-default-rtdb.firebaseio.com") {
		t.Fatalf("ARSC text view omitted relevant values: %s", textXML)
	}

	p, err := NewPipeline(leanPipelineConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	p.result = types.NewAnalysisResult("fixture")
	gotTable := p.scanEmbeddedAPKResources(context.Background(), "recovered_code/stage-2.apk", arsc, nil)
	if gotTable == nil || gotTable.ResolveByName("string", "app_name") != "AU Bank" {
		t.Fatalf("resource table did not reach stage-2 scan: %+v", gotTable)
	}
	const source = "recovered_code/stage-2.apk!/resources.arsc/res/values/strings.xml"
	analysis := p.result.Files[source]
	if analysis == nil {
		t.Fatalf("recovered resource scan missing at %s; files=%v", source, p.result.Files)
	}
	found := false
	for _, ref := range analysis.NetworkReferences {
		found = found || strings.Contains(ref.URL, "brothernb-58e73-default-rtdb.firebaseio.com") && ref.Source == "string/firebase_url"
	}
	if !found {
		t.Fatalf("Firebase endpoint was not retained with resource name and stage-2 provenance: refs=%+v matches=%+v", analysis.NetworkReferences, analysis.Matches)
	}
}

func TestEmbeddedStringResourcePathIsNarrowlyScoped(t *testing.T) {
	for _, name := range []string{
		"res/values/strings.xml",
		"res/values-en/strings.xml",
	} {
		if !isEmbeddedStringResourceXML(name) {
			t.Errorf("expected resource string XML path accepted: %s", name)
		}
	}
	for _, name := range []string{
		"assets/strings.xml",
		"res/xml/strings.xml",
		"res/values/nested/strings.xml",
		"../res/values/strings.xml",
	} {
		if isEmbeddedStringResourceXML(name) {
			t.Errorf("non-values XML path accepted: %s", name)
		}
	}
}

func TestEmbeddedAPKContentRetainsARSCAndStringXMLSeparatelyFromAssets(t *testing.T) {
	arsc := compileEmbeddedResourceFixture(t)
	stringXML := []byte(`<resources><string name="app_name">AU Bank</string></resources>`)
	content, err := readEmbeddedAPKAsset(embeddedTestZIP(t,
		embeddedTestZIPEntry{name: "resources.arsc", data: arsc},
		embeddedTestZIPEntry{name: "res/values/strings.xml", data: stringXML},
		embeddedTestZIPEntry{name: "assets/config.json", data: []byte(`{"enabled":true}`)},
	))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(content.resources, arsc) || !bytes.Equal(content.resourceFiles["res/values/strings.xml"], stringXML) {
		t.Fatalf("resource inputs were not retained: arsc=%d resource files=%v", len(content.resources), content.resourceFiles)
	}
	if len(content.assets) != 1 || string(content.assets["assets/config.json"]) != `{"enabled":true}` {
		t.Fatalf("non-assets resource inputs leaked into metadata asset map: %+v", content.assets)
	}
}
