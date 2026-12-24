package report

import (
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/types"
)

func TestLegacyDocumentationAndGoogleMatchesBecomeContextReferences(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	f := &types.FileAnalysis{Path: "smali/app/Client.smali", IsAppCode: true}
	r.Files[f.Path] = f
	context := map[string]string{
		"developer.android.com":         "http://developer.android.com/reference/Activity#start",
		"admob-gmats.uc.r.appspot.com":  "http://admob-gmats.uc.r.appspot.com/",
		"googleads.g.doubleclick.net":   "http://googleads.g.doubleclick.net/pagead/ads",
		"imasdk.googleapis.com":         "http://imasdk.googleapis.com/js/sdkloader/ima3.js",
		"pagead2.googlesyndication.com": "https://pagead2.googlesyndication.com/pagead/gen_204?id=gmob-apps",
		"www.google.com":                "https://www.google.com/dfp/linkDevice",
		"adservice.google.com":          "https://adservice.google.com/getconfig/pubvendors",
		"csi.gstatic.com":               "https://csi.gstatic.com/csi",
		"goo.gl":                        "https://goo.gl/J1sWQy",
		"play.google.com":               "https://play.google.com/store/apps/details?id=com.amiroid.a2048",
	}
	for host, value := range context {
		for _, category := range []types.Category{types.CategoryNetworkEndpoint, types.CategoryCleartextTraffic} {
			f.Matches = append(f.Matches, types.Match{Category: category, Pattern: value, Metadata: map[string]string{"host": host}})
		}
	}
	for _, value := range []string{"http://www.w3.org/api/upload", "http://site.uc.r.appspot.com/", "http://api.telegram.org/bot123/sendMessage"} {
		f.Matches = append(f.Matches, types.Match{Category: types.CategoryNetworkEndpoint, Pattern: value})
	}
	if got := displayNetworkMatches(f); len(got) != 3 {
		t.Fatalf("displayed matches should contain only independently attributable endpoints: %+v", got)
	}
	intel := buildStaticIntelligence(r, NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators())
	exports := intelligenceExports(intel, time.Time{})
	for host := range context {
		if !hasIOC(intel.References, "domain", host) || hasIOC(intel.IOCs, "domain", host) {
			t.Errorf("context reference %s was lost or treated as an IOC", host)
		}
		for _, format := range []string{"IOC.csv", "IOC.stix.json", "DRAFT.yar"} {
			if strings.Contains(exports[format], host) {
				t.Errorf("context reference %s leaked into %s", host, format)
			}
		}
	}
	for _, host := range []string{"www.w3.org", "site.uc.r.appspot.com", "api.telegram.org"} {
		if !hasIOC(intel.IOCs, "domain", host) {
			t.Errorf("independent endpoint %s lost from IOC export", host)
		}
	}
	// A public-service name cannot conceal a separate request with data or a
	// custom port, even if both literals are present in the same file.
	const upload = "http://imasdk.googleapis.com:8080/collect?token=secret"
	f.Matches = append(f.Matches, types.Match{Category: types.CategoryNetworkEndpoint, Pattern: upload})
	if got := displayNetworkMatches(f); len(got) != 4 {
		t.Fatalf("independent endpoint on same host was hidden: %+v", got)
	}
	intel = buildStaticIntelligence(r, NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators())
	if !hasIOC(intel.IOCs, "domain", "imasdk.googleapis.com") {
		t.Fatal("context reference hid an independent endpoint on the same host")
	}
}

func TestReadmeLinksAreContextButIndependentCodeStillHasIOC(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	doc := &types.FileAnalysis{Path: "assets/2048/README.md", Matches: []types.Match{
		{Category: types.CategoryNetworkEndpoint, Pattern: "http://saming.fr/p/2048/"},
		{Category: types.CategoryCleartextTraffic, Pattern: "http://gabrielecirulli.github.io/2048/"},
	}}
	r.Files[doc.Path] = doc
	if got := displayNetworkMatches(doc); len(got) != 0 {
		t.Fatalf("README links leaked into legacy findings: %+v", got)
	}
	build := func() StaticIntelligenceView {
		return buildStaticIntelligence(r, NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators())
	}
	intel := build()
	for _, host := range []string{"saming.fr", "gabrielecirulli.github.io"} {
		if hasIOC(intel.IOCs, "domain", host) || !hasIOC(intel.References, "domain", host) {
			t.Errorf("README reference lost or promoted: %s", host)
		}
	}
	app := &types.FileAnalysis{Path: "assets/2048/README.js", NetworkReferences: []types.NetworkReference{{URL: "http://saming.fr/upload"}}}
	r.Files[app.Path] = app
	if intel = build(); !hasIOC(intel.IOCs, "domain", "saming.fr") {
		t.Fatal("README provenance concealed independent application endpoint")
	}
}

func TestReportContactsRemoveControlEscapesWithoutChangingMailboxes(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	f := &types.FileAnalysis{Path: "smali/app/Contact.smali"}
	r.Files[f.Path] = f
	for _, value := range []string{
		"android@android.com", "u0013android@android.com", "\x13android@android.com", `\u0013ANDROID@ANDROID.COM`,
		`\nOperator@controller.example\r`, "\x13reader@android.com\x1f", `prefix\u0013operator@controller.example`,
		`aliceu0061@controller.example`, `support@u0061-controller.example`, `u0013operator@controller.example`,
	} {
		f.Matches = append(f.Matches, types.Match{Category: types.CategoryEmailAddress, Pattern: value})
	}
	want := map[string]bool{
		"Operator@controller.example": true, "reader@android.com": true, "aliceu0061@controller.example": true,
		"support@u0061-controller.example": true, "u0013operator@controller.example": true,
	}
	for _, indicator := range NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators() {
		if indicator.Kind != "email" || !want[indicator.Value] {
			t.Errorf("unexpected contact: %+v", indicator)
		}
		delete(want, indicator.Value)
	}
	if len(want) != 0 {
		t.Errorf("missing preserved contacts: %v", want)
	}
}
