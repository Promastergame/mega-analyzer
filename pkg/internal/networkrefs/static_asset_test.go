package networkrefs

import "testing"

func TestKnownIconServiceRequestIsBounded(t *testing.T) {
	for _, tc := range []struct {
		url   string
		asset bool
	}{
		{"https://img.icons8.com/?size=96&id=zB8j6RfneRmV&format=png", true},
		{"https://img.icons8.com/?format=svg&id=1234&size=64", true},
		{"https://img.icons8.com/icon.png", true},
		{"https://img.icons8.com/api/upload?size=96&id=123&format=png", false},
		{"https://img.icons8.com/?size=96&id=123&format=png&data=otp", false},
		{"https://img.icons8.com/?size=96&id=123&format=png&id=otp", false},
		{"https://img.icons8.com/?size=96&id=123&format=html", false},
		{"https://img.icons8.com/?size=96&id=123&format=png;data=otp", false},
		{"https://img.icons8.com/?size=999999&id=123&format=png", false},
		{"https://img.icons8.com/?size=96&id=123%2Fcommand&format=png", false},
		{"https://img.icons8.com:8443/?size=96&id=123&format=png", false},
		{"https://actor@img.icons8.com/?size=96&id=123&format=png", false},
		{"https://img.icons8.com.evil.org/?size=96&id=123&format=png", false},
		{"https://controller.example.org/?size=96&id=123&format=png", false},
		{"https://controller.example.org/command.png", false},
		{"http://img.icons8.com/?size=96&id=123&format=png", false},
	} {
		t.Run(tc.url, func(t *testing.T) {
			if got := IsKnownStaticAssetURL(tc.url); got != tc.asset {
				t.Fatalf("asset=%v want=%v", got, tc.asset)
			}
			omit, role := ReferenceContext(tc.url, false)
			if omit || (role == "Static asset reference") != tc.asset {
				t.Fatalf("omit=%v role=%q asset=%v", omit, role, tc.asset)
			}
		})
	}
}
