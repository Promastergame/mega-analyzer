package networkrefs

import "testing"

func TestSimilarBrandDomainUsesSupportedParentLabel(t *testing.T) {
	cases := map[string]string{
		"c2.microssoft.net":                    "microsoft.com",
		"m.gstati.io.":                         "gstatic.com",
		"app.microssoft.co.uk":                 "microsoft.com",
		"APP.MICROSSOFT.CO.UK.":                "microsoft.com",
		"app.microssoft.com.au":                "microsoft.com",
		"app.microssoft.co.jp":                 "microsoft.com",
		"app.microssoft.com.cn":                "microsoft.com",
		"app.microssoft.co.in":                 "microsoft.com",
		"mail.google.com":                      "",
		"microssoft.example.com":               "",
		"microssoft.github.io":                 "",
		"microssoft.pages.dev":                 "",
		"microssoft.blogspot.com":              "",
		"onmicrosoft.com":                      "",
		"tenant.onmicrosoft.com":               "",
		"app.microssoft.compute.amazonaws.com": "",
		"microssoft.co.uk.example.com":         "",
		"www.microssoft.a.ck":                  "",
		"app.microssoft.xn--55qx5d.cn":         "",
		"app.microssoft.city.kawasaki.jp":      "",
		"microssoft.school.sch.uk":             "",
		"microssoft.unknown":                   "",
		"microssoft.onion":                     "",
		"google.com.example.org":               "",
		"microsoft.net":                        "",
		"127.0.0.1":                            "",
		"microssoft..com":                      "",
		"microssoft.com..":                     "",
	}
	for host, want := range cases {
		if got := SimilarBrandDomain(host); got != want {
			t.Errorf("SimilarBrandDomain(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestBrandComparisonDomain(t *testing.T) {
	for _, tc := range []struct{ host, domain, suffix string }{
		{"app.microssoft.co.uk", "microssoft.co.uk", "co.uk"},
		{"APP.MICROSSOFT.CO.UK.", "microssoft.co.uk", "co.uk"},
		{"app.microssoft.com.au", "microssoft.com.au", "com.au"},
		{"app.microssoft.co.jp", "microssoft.co.jp", "co.jp"},
		{"www.microssoft.a.ck", "", ""},
		{"app.www.ck", "", ""},
		{"app.microssoft.xn--55qx5d.cn", "", ""},
		{"app.microssoft.city.kawasaki.jp", "", ""},
		{"microssoft.school.sch.uk", "", ""},
		{"co.uk", "", ""},
		{"microssoft.github.io", "github.io", "io"},
		{"app.microssoft.compute.amazonaws.com", "amazonaws.com", "com"},
		{"microssoft.unknown", "", ""},
		{"microssoft.onion", "", ""},
		{"", "", ""},
		{"localhost", "", ""},
		{"127.0.0.1", "", ""},
		{"https://microssoft.com/", "", ""},
	} {
		domain, suffix := brandComparisonDomain(tc.host)
		if domain != tc.domain || suffix != tc.suffix {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", tc.host, domain, suffix, tc.domain, tc.suffix)
		}
	}
}
