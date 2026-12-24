package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestWebviewLureThroughFileScopedPipeline(t *testing.T) {
	engine := loadRulesEngine()
	if engine == nil {
		t.Fatal("rules engine unavailable")
	}
	fa := types.NewFileAnalysis("Bison.smali", types.FileTypeSmali, 100)
	fa.SmaliClass = &types.SmaliClass{
		Name: "com.sync.media.hub.Bison", SuperClass: "android.app.Activity", IsAppCode: true,
		Methods: []types.SmaliMethod{{
			Name: "run",
			Invokes: []types.Invoke{
				{Class: "android/webkit/WebView", Method: "addJavascriptInterface"},
				{Class: "android/webkit/WebView", Method: "evaluateJavascript"},
			},
		}},
	}
	fa.RecoveredStrings = []string{"android.settings.MANAGE_UNKNOWN_APP_SOURCES"}
	results := evaluateOneFileScoped(engine, fa, nil)
	var fired []string
	for _, res := range results {
		fired = append(fired, res.RuleID)
	}
	if !strings.Contains(strings.Join(fired, ","), "module.webview_install_lure") {
		t.Fatalf("lure not fired through pipeline path; got %v", fired)
	}
}

func TestCompressionDictionaryCannotTriggerDisposableTLDCombo(t *testing.T) {
	engine := loadRulesEngine()
	if engine == nil {
		t.Fatal("rules engine unavailable")
	}
	// Brotli's static dictionary contains concatenated prose and URL fragments.
	// A fragment that happens to look like a disposable-TLD URL is not app
	// evidence and must not produce c2_disposable_tld_url.
	fa := types.NewFileAnalysis("smali/org/brotli/dec/Dictionary$DataHolder2.smali", types.FileTypeSmali, 100)
	fa.IsLibrary = true
	fa.SmaliClass = &types.SmaliClass{
		Name:    "org.brotli.dec.Dictionary$DataHolder2",
		Methods: []types.SmaliMethod{{StringConsts: []types.StringConstant{{Value: "http://www.example.click/path"}}}},
	}
	for _, res := range evaluateOneFileScoped(engine, fa, nil) {
		if res.RuleID == "c2_disposable_tld_url" {
			t.Fatalf("compression dictionary triggered malware combo: %+v", res)
		}
	}

	app := types.NewFileAnalysis("smali/com/example/Loader.smali", types.FileTypeSmali, 100)
	app.IsAppCode = true
	app.SmaliClass = &types.SmaliClass{
		Name:    "com.example.Loader",
		Methods: []types.SmaliMethod{{StringConsts: []types.StringConstant{{Value: "https://panel.example.click/api"}}}},
	}
	fired := false
	for _, res := range evaluateOneFileScoped(engine, app, nil) {
		if res.RuleID == "c2_disposable_tld_url" {
			fired = true
		}
	}
	if !fired {
		t.Fatal("real app URL no longer triggers disposable-TLD combo")
	}
}
