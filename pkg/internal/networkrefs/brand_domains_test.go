package networkrefs

import "testing"

func TestSimilarBrandDomainUsesRegistrableLabel(t *testing.T) {
	cases := map[string]string{
		"c2.microssoft.net":      "microsoft.com",
		"m.gstati.io.":           "gstatic.com",
		"app.microssoft.co.uk":   "microsoft.com",
		"mail.google.com":        "",
		"microssoft.example.com": "",
		"microssoft.github.io":   "",
		"google.com.example.org": "",
		"microsoft.net":          "",
		"127.0.0.1":              "",
	}
	for host, want := range cases {
		if got := SimilarBrandDomain(host); got != want {
			t.Errorf("SimilarBrandDomain(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestICANNRegistrableDomain(t *testing.T) {
	for _, tc := range []struct{ host, domain, suffix string }{
		{"app.microssoft.co.uk", "microssoft.co.uk", "co.uk"},
		{"www.microssoft.a.ck", "microssoft.a.ck", "a.ck"},
		{"app.www.ck", "www.ck", "ck"},
		{"app.microssoft.xn--55qx5d.cn", "microssoft.xn--55qx5d.cn", "xn--55qx5d.cn"},
		{"microssoft.github.io", "", ""},
		{"app.microssoft.compute.amazonaws.com", "", ""},
		{"microssoft.unknown", "", ""},
	} {
		domain, suffix := icannRegistrableDomain(tc.host)
		if domain != tc.domain || suffix != tc.suffix {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", tc.host, domain, suffix, tc.domain, tc.suffix)
		}
	}
}
