package pipeline

import (
	"maps"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func TestDocumentationAndGoogleLiteralsAreOnlyNetworkContext(t *testing.T) {
	for _, test := range []struct {
		value, path, role string
	}{
		{"http://developer.android.com/reference/Activity#start", "smali/app/Client.smali", networkrefs.SDKDocumentationReferenceRole},
		{"http://www.w3.org/ns/ttml#parameter", "smali/app/Client.smali", networkrefs.SDKDocumentationReferenceRole},
		{"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd", "smali/app/Client.smali", networkrefs.SDKDocumentationReferenceRole},
		{"http://saming.fr/p/2048/", "assets/2048/README.md", networkrefs.SDKDocumentationReferenceRole},
		{"http://adservice.google.com/getconfig/pubvendors", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://csi.gstatic.com/csi", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://goo.gl/J1sWQy", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://play.google.com/store/apps/details?id=com.amiroid.a2048", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://www.google.com/dfp/linkDevice", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://pagead2.googlesyndication.com/pagead/gen_204?id=gmob-apps", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://pagead2.googlesyndication.com/pagead/ping?e=2&f=1", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://admob-gmats.uc.r.appspot.com/", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://googleads.g.doubleclick.net/pagead/ads", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://imasdk.googleapis.com/js/sdkloader/ima3.js", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://pagead2.googlesyndication.com/pagead/gen_204", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://www.google.com/", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://googleads.g.doubleclick.net/mads/static/mad/sdk/native/production/native_ads.js", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://imasdk.googleapis.com/admob/sdkloader/native_video.html", "smali/app/Client.smali", networkrefs.GooglePlatformReferenceRole},
		{"http://imasdk.googleapis.com/sdk", "classes2.dex!/smali/com/google/ads/interactivemedia/v3/Client.smali", networkrefs.IMAServiceReferenceRole},
	} {
		t.Run(test.value, func(t *testing.T) {
			for _, hidden := range []bool{false, true} {
				content := `const-string v0, "` + test.value + `"`
				f := &types.FileAnalysis{Path: test.path}
				if hidden {
					NewHiddenArrayStringsDetector().Detect(makeCtx(hiddenArrayBlockWords(test.value)), f)
				} else {
					ctx := makeCtx(content)
					ctx.IsAppCode = true
					NewEndpointDetector().Detect(ctx, f)
					NewVulnNetworkDetector().Detect(ctx, f)
				}
				if len(f.NetworkReferences) != 1 || f.NetworkReferences[0].Role != test.role || f.NetworkReferences[0].URL != test.value || len(f.Matches) != 0 {
					t.Errorf("hidden=%t: refs=%+v, matches=%+v", hidden, f.NetworkReferences, f.Matches)
				}
			}
		})
	}
}

func TestPackagedTextDocumentURLsAreInventoriedWithoutLegacyMatches(t *testing.T) {
	const value = "http://legal-documents.org/guide"
	for _, path := range []string{
		"assets/2048/guide.md", "META-INF/LICENSE-APACHE", "META-INF/NOTICE_1.txt",
		"assets/2048/README_ru.txt", "assets/2048/CHANGELOG-new.rst",
	} {
		f := &types.FileAnalysis{Path: path}
		ctx := makeCtx("See " + value)
		ctx.FileType, ctx.IsAppCode = types.FileTypeResource, true
		NewEndpointDetector().Detect(ctx, f)
		NewVulnNetworkDetector().Detect(ctx, f)
		if len(f.NetworkReferences) != 1 || f.NetworkReferences[0].Role != networkrefs.SDKDocumentationReferenceRole || len(f.Matches) != 0 {
			t.Errorf("%s: refs=%+v matches=%+v", path, f.NetworkReferences, f.Matches)
		}
	}
	for _, path := range []string{"assets/2048/README.js", "res/raw/LICENSE_config.json", "smali/app/CHANGELOG.smali"} {
		ctx := makeCtx(`const-string v0, "` + value + `"`)
		ctx.IsAppCode = true
		f := &types.FileAnalysis{Path: path}
		NewEndpointDetector().Detect(ctx, f)
		NewVulnNetworkDetector().Detect(ctx, f)
		if len(f.Matches) != 2 || len(f.NetworkReferences) != 0 {
			t.Errorf("%s: name prefix suppressed code/config evidence: %+v", path, f)
		}
	}
}

func TestDocumentationAndGoogleContextDoesNotSuppressOtherHTTP(t *testing.T) {
	for _, value := range []string{
		"http://developer.android.com/reference/Activity?token=secret",
		"http://www.w3.org/upload",
		"http://www.google.com:8443/",
		"http://www.google.com/collect",
		"http://goo.gl/Payload",
		"http://play.google.com/store/apps/details?id=com.amiroid.a2048&redirect=https://controller.example.net",
		"http://pagead2.googlesyndication.com/pagead/ping?e=2&f=1&data=secret",
		"http://imasdk.googleapis.com@controller.example.net/",
		"http://googleads.g.doubleclick.net/pagead/ads?token=secret",
		"http://googleads.g.doubleclick.net/pagead/unrelated-upload",
		"http://pagead2.googlesyndication.com.actor.example.net/pagead/ads",
		"http://actor.uc.r.appspot.com/",
		"http://api.telegram.org/bot123/sendMessage",
	} {
		t.Run(value, func(t *testing.T) {
			ctx := makeCtx(`const-string v0, "` + value + `"`)
			ctx.IsAppCode = true
			f := &types.FileAnalysis{Path: "smali/app/Client.smali"}
			NewEndpointDetector().Detect(ctx, f)
			NewVulnNetworkDetector().Detect(ctx, f)
			var endpoint, cleartext bool
			for _, match := range f.Matches {
				if match.Pattern != value {
					continue
				}
				if match.Category == types.CategoryCleartextTraffic {
					cleartext = true
				} else {
					endpoint = true
				}
			}
			if len(f.NetworkReferences) != 0 || !endpoint || !cleartext {
				t.Errorf("endpoint or cleartext finding lost: refs=%+v, matches=%+v", f.NetworkReferences, f.Matches)
			}
		})
	}
}

func TestSmaliContactsHandleControlEscapesAndKeepRealMailboxes(t *testing.T) {
	values := []string{
		"android@android.com", `\u0013android@android.com`, "\x13android@android.com",
		"u0013android@android.com", `\nsecurity@android.com`,
		`\u0013Operator@controller.example`, `\nreader@android.com\r`, `\x13support@controller.example`,
		`u0061-real@controller.example`, `testu0013@controller.example`, `u0013operator@controller.example`,
	}
	want := map[string]bool{
		"Operator@controller.example": true, "reader@android.com": true, "support@controller.example": true,
		"u0061-real@controller.example": true, "testu0013@controller.example": true, "u0013operator@controller.example": true,
	}
	for _, hidden := range []bool{false, true} {
		var content strings.Builder
		for _, value := range values {
			if hidden {
				content.WriteString(hiddenArrayBlockWords(value) + "\n")
			} else {
				content.WriteString(`const-string v0, "` + value + "\"\n")
			}
		}
		got := make(map[string]bool)
		for _, match := range runHiddenArrayDetector(t, content.String()) {
			if match.Category == types.CategoryEmailAddress {
				got[match.Pattern] = true
			}
		}
		if !maps.Equal(got, want) {
			t.Errorf("hidden=%t: emails = %v, want %v", hidden, got, want)
		}
	}
}
