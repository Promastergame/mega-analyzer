package networkrefs

import "testing"

func TestDeclaredVersionsRequireNamesAndBareValues(t *testing.T) {
	for _, name := range []string{"VERSION_NAME", "SDK_VERSION", "getVersionName", "getSdkVersion", "LIBRARY_VERSION", "ADAPTER_VERSION", "getAdapterVersion"} {
		if !IsDeclaredVersionAddress(name, "5.27.2.0") {
			t.Errorf("explicit version declaration %s became an address", name)
		}
		for _, value := range []string{"https://5.27.2.0/api", "5.27.2.0:443"} {
			if IsDeclaredVersionAddress(name, value) {
				t.Errorf("explicit endpoint was suppressed: %s %s", name, value)
			}
		}
	}
	for _, name := range []string{"SERVER_IP", "versionNameServer", "sdk_version_endpoint"} {
		if IsDeclaredVersionAddress(name, "5.27.2.0") {
			t.Errorf("unrelated field was suppressed: %s", name)
		}
	}
}
