package manifestaudit

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader/axml"
)

func TestSecretDialerCodesRequireSameReceiverFilter(t *testing.T) {
	filter := `<intent-filter><action android:name="android.provider.Telephony.SECRET_CODE"/><data android:scheme="android_secret_code" android:host="7777"/></intent-filter>`
	for _, tc := range []struct {
		name, receiver, filters string
		want                    bool
	}{
		{"valid", "", filter, true},
		{"modern_action", "", strings.ReplaceAll(filter, "android.provider.Telephony.SECRET_CODE", "android.telephony.action.SECRET_CODE"), true},
		{"no_action", "", strings.ReplaceAll(filter, "android.provider.Telephony.SECRET_CODE", "fixture.OTHER"), false},
		{"wrong_scheme", "", strings.ReplaceAll(filter, "android_secret_code", "ordinary"), false},
		{"unresolved_host", "", strings.ReplaceAll(filter, "7777", "@string/code"), false},
		{"wildcard_host", "", strings.ReplaceAll(filter, "7777", "*"), false},
		{"disabled", ` android:enabled="false"`, filter, false},
		{"split_filters", "", `<intent-filter><action android:name="android.provider.Telephony.SECRET_CODE"/></intent-filter><intent-filter><data android:scheme="android_secret_code" android:host="7777"/></intent-filter>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			xml := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app"><application><receiver android:name=".SecretCodeReceiver"` + tc.receiver + `>` + tc.filters + `</receiver></application></manifest>`
			manifest, err := axml.DecodePlainXML([]byte(xml))
			if err != nil {
				t.Fatal(err)
			}
			report := Audit("fixture.apk", manifest)
			var found []Issue
			for _, issue := range report.Issues {
				if issue.ID == "manifest.secret_dialer_code" {
					found = append(found, issue)
				}
			}
			if (len(found) > 0) != tc.want {
				t.Fatalf("unexpected code detection: %+v", found)
			}
			if tc.want && (len(found) != 1 || found[0].Severity != SevMedium || found[0].Payload != "*#*#7777#*#*") {
				t.Fatalf("code or severity lost: %+v", found)
			}
		})
	}
}

func TestSecretDialerCodesAggregateCodesWithoutLosingSecondCode(t *testing.T) {
	m := &axml.Manifest{Receivers: []axml.Component{{Name: ".Secret", IntentFilts: []axml.IntentFilter{{Actions: []string{"android.provider.Telephony.SECRET_CODE"}, DataScheme: []string{"android_secret_code"}, DataHost: []string{"7777", "7777", "8888"}}}}}}
	report := Audit("fixture.apk", m)
	for _, issue := range report.Issues {
		if issue.ID == "manifest.secret_dialer_code" {
			if issue.Payload != "*#*#7777#*#*\n*#*#8888#*#*" {
				t.Fatalf("lost or duplicated dialer code: %+v", issue)
			}
			return
		}
	}
	t.Fatal("missing dialer issue")
}

func TestManifestCustomDeepLinksPreserveFilterAndPathConstraints(t *testing.T) {
	xml := `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app"><application><activity android:name=".Main" android:exported="true"><intent-filter><action android:name="android.intent.action.VIEW"/><category android:name="android.intent.category.BROWSABLE"/><data android:scheme="vpnbloqueio"/></intent-filter><intent-filter><action android:name="android.intent.action.VIEW"/><data android:scheme="fixture" android:host="example.test" android:path="/exact" android:pathPrefix="/prefix" android:pathPattern="/any/.*"/></intent-filter><intent-filter><action android:name="fixture.NOT_VIEW"/><data android:scheme="not-a-link"/></intent-filter><intent-filter><action android:name="android.intent.action.VIEW"/><data android:scheme="https" android:host="example.test"/></intent-filter></activity></application></manifest>`
	manifest, err := axml.DecodePlainXML([]byte(xml))
	if err != nil {
		t.Fatal(err)
	}
	report := Audit("fixture.apk", manifest)
	if len(report.DeepLinks) != 2 {
		t.Fatalf("custom scheme inventory: %+v", report.DeepLinks)
	}
	first, second := report.DeepLinks[0], report.DeepLinks[1]
	if first.Scheme != "vpnbloqueio" || len(first.Hosts) != 0 || !first.Browsable || !first.Exported || !first.Enabled {
		t.Fatalf("hostless link/state missing: %+v", first)
	}
	if second.Browsable || second.Scheme != "fixture" || strings.Join(second.Hosts, ",") != "example.test" || strings.Join(second.Paths, ",") != "/exact" || strings.Join(second.PathPrefixes, ",") != "/prefix" || strings.Join(second.PathPatterns, ",") != "/any/.*" {
		t.Fatalf("filter leakage/path loss: %+v", second)
	}
	md := RenderMarkdown(report)
	for _, required := range []string{"## Deep links", "vpnbloqueio://", "prefix=/prefix", "pattern=/any/.*"} {
		if !strings.Contains(md, required) {
			t.Errorf("sidecar omits %q", required)
		}
	}
}
