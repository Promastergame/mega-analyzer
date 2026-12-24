package report

import (
	"net/url"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestMediaSDKMetadataDoesNotLeakIntoNetworkOrIOCInventory(t *testing.T) {
	r := types.NewAnalysisResult("media-sdk.apk")
	for _, tc := range []struct {
		path   string
		values []string
	}{
		{"classes4.dex!/smali/com/google/ads/interactivemedia/v3/internal/zzan.smali", []string{"https://aomedia.org/emsg/ID3", "https://dashif.org/guidelines/last-segment-number", "https://g.co/dev/ima", "https://en.wikipedia.org/wiki/ISO_8601"}},
		{"smali/com/google/android/exoplayer2/metadata/Metadata.smali", []string{"http://ns.adobe.com/xap/1.0/", "http://schemas.microsoft.com/DRM/2007/03/protocols", "https://developer.apple.com/streaming/emsg-id3", "http://www.w3.org/ns/ttml"}},
		{"smali/androidx/media3/common/Metadata.smali", []string{"https://github.com/google/ExoPlayer/issues/123", "https://developer.android.com/reference/android/media/MediaCodec"}},
		{"smali/com/thoughtworks/xstream/io/xml/DomWriter.smali", []string{"http://apache.org/xml/features/disallow-doctype-decl", "http://www.dom.com/my/namespace", "http://xml.org/sax/features/namespaces", "http://xmlpull.org/v1/doc/features.html", "com.thoughtworks.xstream"}},
		{"smali/com/sensorsdata/analytics/NetworkUtils.smali", []string{"https://manual.sensorsdata.cn/sa/latest", "http://default.url/"}},
		{"smali/androidx/browser/customtabs/CustomTabsIntent$Builder.smali", []string{"https://www.example.com/"}},
	} {
		f := &types.FileAnalysis{Path: tc.path}
		for _, value := range tc.values {
			u, _ := url.Parse(value)
			f.NetworkReferences = append(f.NetworkReferences, types.NetworkReference{URL: value})
			f.Matches = append(f.Matches, types.Match{Categorized: types.Categorized{Category: types.CategoryNetworkEndpoint}, Pattern: value, Metadata: map[string]string{"host": u.Hostname()}})
		}
		r.Files[tc.path] = f
	}
	const xmlPath = "smali/com/thoughtworks/xstream/io/xml/DomReader.smali"
	r.Files[xmlPath] = &types.FileAnalysis{Path: xmlPath, Matches: []types.Match{{Categorized: types.Categorized{Category: types.CategoryEmailAddress}, Pattern: "null@null.xml"}}}
	const appPath = "smali/app/Installer.smali"
	r.Files[appPath] = &types.FileAnalysis{Path: appPath, IsAppCode: true, NetworkReferences: []types.NetworkReference{{URL: "http://api.360mads.com/api/device/getUpdateConfig"}}}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(items) != 8 {
		t.Fatalf("documentation references or update endpoint lost: %+v", items)
	}
	intel := buildStaticIntelligence(r, items)
	if len(intel.IOCs) != 1 || !hasIOC(intel.IOCs, "domain", "api.360mads.com") {
		t.Fatalf("documentation references leaked into IOC summary: %+v", intel.IOCs)
	}
	for _, host := range []string{"aomedia.org", "developer.android.com", "developer.apple.com", "ns.adobe.com", "schemas.microsoft.com", "www.w3.org", "xmlpull.org"} {
		if hasIOC(intel.IOCs, "domain", host) || !hasIOC(intel.References, "domain", host) {
			t.Errorf("documentation host did not remain in context references: %s", host)
		}
	}
}

func TestMediaSDKMetadataFilterPreservesIndependentEndpoints(t *testing.T) {
	r := types.NewAnalysisResult("fixture.apk")
	const sdkPath = "smali/com/google/android/exoplayer2/Source.smali"
	r.Files[sdkPath] = &types.FileAnalysis{Path: sdkPath, NetworkReferences: []types.NetworkReference{
		{URL: "https://aomedia.org/emsg/ID3"},
		{URL: "https://aomedia.org/api/upload"},
		{URL: "https://github.com/actor/repo/releases/download/v1/payload.apk"},
		{URL: "https://github.com/google/ExoPlayer/releases/download/v1/payload.apk"},
		{URL: "https://sdk-controller.example.org/config"},
	}}
	const appPath = "smali/app/Client.smali"
	r.Files[appPath] = &types.FileAnalysis{Path: appPath, IsAppCode: true, NetworkReferences: []types.NetworkReference{
		{URL: "https://developer.apple.com/api/upload"}, {URL: "https://www.example.com/api"},
	}, Matches: []types.Match{{Categorized: types.Categorized{Category: types.CategoryEmailAddress}, Pattern: "operator@control.example"}}}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(items) != 6 {
		t.Fatalf("independent SDK/app endpoint was suppressed: %+v", items)
	}
}
