package networkrefs

import (
	"regexp"
	"testing"
)

func TestOIDReferenceKeepsExplicitEndpointsAndOrdinaryIPs(t *testing.T) {
	re := regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	for _, tc := range []struct {
		value string
		oid   bool
	}{
		{"2.5.29.37", true}, {"2.5.4.3", true}, {"1.3.36.3", true},
		{"1.2.840.10045.4.3.2", true}, {"2.16.840.1.101.3.4.2.1", true},
		{"http://2.5.29.37/gate", false}, {"2.5.4.3:8443", false},
		{"1.9.4.1", false}, {"1.2.3.4", false}, {"2.31.50.67", false},
	} {
		data := []byte(tc.value)
		for _, loc := range re.FindAllIndex(data, -1) {
			if got := IsOIDReference(data, loc[0], loc[1]); got != tc.oid {
				t.Errorf("%q: OID=%v want %v", tc.value, got, tc.oid)
			}
		}
	}
}
