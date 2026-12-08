package pipeline

import (
	"fmt"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
)

func TestDangerousPermissionClassificationDoesNotClaimRuntimeGrant(t *testing.T) {
	for _, tc := range []struct {
		target, model, limit string
	}{
		{"21", "legacy_target_compatibility", "install-time or compatibility grants"},
		{"23", "runtime_on_android_6_plus", "runtime requests on Android 6.0 and later"},
		{"35", "runtime_on_android_6_plus", "runtime requests on Android 6.0 and later"},
		{"", "unknown_platform_and_target", "current grants are not available"},
	} {
		t.Run("target_"+tc.target, func(t *testing.T) {
			sdk := ""
			if tc.target != "" {
				sdk = fmt.Sprintf(`<uses-sdk android:targetSdkVersion="%s"/>`, tc.target)
			}
			ctx, analysis := manifestTestCtx("AndroidManifest.xml", `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="fixture.app">`+sdk+`
  <uses-permission android:name="android.permission.SEND_SMS"/>
  <application/>
</manifest>`)
			NewManifestInfoDetector().Detect(ctx, analysis)
			match := findMatchByPattern(analysis.Matches, "android.permission.SEND_SMS")
			if match == nil {
				t.Fatal("permission declaration was suppressed")
			}
			if match.Context != "Dangerous permission declaration" || match.Metadata["grant_status"] != "not_established" || match.Metadata["permission_grant_model"] != tc.model {
				t.Fatalf("declaration claimed a grant or used the wrong compatibility model: %+v", match)
			}
			limits := strings.Join(match.Explanation.Limitations, " ")
			if !strings.Contains(limits, tc.limit) || !strings.Contains(limits, "does not establish a granted permission") {
				t.Fatalf("grant model caveat missing: %s", limits)
			}
			if converted := typedFindingFromMatch(*match, ""); converted.Kind != finding.KindInventory || len(converted.CWE) != 0 || match.IsCritical {
				t.Fatalf("declaration became an executed capability/security defect: %+v", converted)
			}
		})
	}
}
