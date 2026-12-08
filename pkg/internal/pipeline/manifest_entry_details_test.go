package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestManifestEntryDetailsRetainDeepLinksAndMediumDialerCode(t *testing.T) {
	ctx, analysis := manifestTestCtx("AndroidManifest.xml", `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app">
<application><receiver android:name=".SecretCodeReceiver"><intent-filter><action android:name="android.provider.Telephony.SECRET_CODE"/><data android:scheme="android_secret_code" android:host="7777"/></intent-filter></receiver>
<activity android:name=".Main"><intent-filter><action android:name="android.intent.action.VIEW"/><category android:name="android.intent.category.BROWSABLE"/><data android:scheme="vpnbloqueio"/></intent-filter></activity></application></manifest>`)
	NewVulnManifestDetector().Detect(ctx, analysis)
	if len(analysis.ManifestDeepLinks) != 1 || analysis.ManifestDeepLinks[0].Scheme != "vpnbloqueio" || analysis.ManifestDeepLinks[0].Line != 3 || analysis.ManifestDeepLinks[0].File != "AndroidManifest.xml" || !analysis.ManifestDeepLinks[0].Browsable {
		t.Fatalf("deep link inventory lost: %+v", analysis.ManifestDeepLinks)
	}
	for _, match := range analysis.Matches {
		if match.Metadata["rule_id"] == "manifest.secret_dialer_code" {
			item := typedFindingFromMatch(match, "")
			if item.Kind != finding.KindMalware || item.Severity != "medium" || match.Metadata["finding_kind"] != "malware" || match.Severity != types.SeverityMedium || !strings.Contains(item.Title, "*#*#7777#*#*") || len(item.Evidence) != 1 || item.Evidence[0].Snippet != "*#*#7777#*#*" || item.Locations[0].Line != 2 {
				t.Fatalf("dialer finding lost code/severity/provenance: %+v", item)
			}
			return
		}
	}
	t.Fatal("missing dialer code finding")
}

func TestSecretDialerArtifactUsesCanonicalRuleAndReceiverEvidence(t *testing.T) {
	loc := finding.Location{File: "AndroidManifest.xml", Class: ".SecretCodeReceiver"}
	item := typedFindingFromArtifact(types.ArtifactFinding{Path: "mobsf/MANIFEST_AUDIT.md", Severity: types.SeverityMedium,
		Reason: "[manifest.secret_dialer_code] Secret dialer code: *#*#7777#*#*: .SecretCodeReceiver",
		Title:  "Secret dialer code: *#*#7777#*#*", Description: "Receiver .SecretCodeReceiver declares a secret-code intent filter.",
		Payload: "*#*#7777#*#*", Stages: []string{"module: manifest_audit", "target: AndroidManifest.xml"},
		Evidence: []finding.Evidence{finding.NewEvidence("manifest_secret_dialer_code", "Declared dialer sequence", "*#*#7777#*#*", loc)}})
	if item.RuleID != "manifest.secret_dialer_code" || item.Kind != finding.KindMalware || item.Severity != "medium" ||
		len(item.Locations) != 1 || item.Locations[0].Class != ".SecretCodeReceiver" || item.Locations[0].File != "AndroidManifest.xml" ||
		len(item.CWE) != 0 || item.Explanation == nil || item.Explanation.Status != "heuristic" {
		t.Fatalf("sidecar-only dialer lost canonical identity/assessment: %+v", item)
	}
}

func TestManifestDeepLinkSourceDoesNotBorrowOtherComponentScheme(t *testing.T) {
	ctx, analysis := manifestTestCtx("AndroidManifest.xml", `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app"><application>
<activity android:name=".First"><intent-filter><action android:name="android.intent.action.VIEW"/><data android:scheme="fixture"/></intent-filter></activity>
<activity android:name=".Second"><intent-filter><action android:name="android.intent.action.VIEW"/><data android:scheme="fixture"/></intent-filter></activity>
</application></manifest>`)
	NewVulnManifestDetector().Detect(ctx, analysis)
	if len(analysis.ManifestDeepLinks) != 2 || analysis.ManifestDeepLinks[0].Line != 2 || analysis.ManifestDeepLinks[1].Line != 3 {
		t.Fatalf("deep link source was borrowed across components: %+v", analysis.ManifestDeepLinks)
	}
}
