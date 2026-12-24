package manifestaudit

import (
	"mega-analyzer/pkg/internal/apkloader/axml"
	"testing"
)

func TestProtectedBroadcastReceiversAndMixedCustomActions(t *testing.T) {
	for _, tc := range []struct {
		actions []string
		want    bool
	}{
		{[]string{"android.provider.Telephony.SMS_RECEIVED"}, false},
		{[]string{"android.intent.action.BOOT_COMPLETED", "android.intent.action.ACTION_POWER_CONNECTED", "android.intent.action.USER_PRESENT"}, false},
		{[]string{"android.provider.Telephony.SMS_RECEIVED", "com.app.RESTART"}, true},
		{nil, true},
	} {
		m := &axml.Manifest{TargetSDK: 28, Receivers: []axml.Component{{Name: "com.app.Receiver", Exported: boolPtr(true), IntentFilts: []axml.IntentFilter{{Actions: tc.actions}}}}}
		got := hasIssue(Audit("app.apk", m), "receiver_exported_no_permission") != nil
		if got != tc.want {
			t.Fatalf("actions=%v finding=%v want=%v", tc.actions, got, tc.want)
		}
	}
}
