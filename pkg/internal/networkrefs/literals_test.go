package networkrefs

import "testing"

func TestExplicitURLHostnamesDoNotRequireBareDomainAllowlist(t *testing.T) {
	for _, host := range []string{"api.example.es", "tracker.example.br", "gateway.example.it", "example.ch", "example.kr", "example.xn--p1ai"} {
		if !IsURLHostname(host) || len(LiteralURLs("https://"+host+"/api")) != 1 {
			t.Errorf("explicit URL lost: %s", host)
		}
	}
	for _, host := range []string{"www.jpg", "www.a", "host.123", "bad_host.es", "-host.es", "host..es"} {
		if IsURLHostname(host) || len(LiteralURLs("http://"+host)) != 0 {
			t.Errorf("residue accepted as URL: %s", host)
		}
	}
}
