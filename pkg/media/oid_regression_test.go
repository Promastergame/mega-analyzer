package media

import "testing"

func TestIOCsRejectOIDsAndKeepExplicitIPs(t *testing.T) {
	iocs := ExtractIOCs([]byte("2.5.29.37\x002.5.4.3\x001.3.36.3\x001.2.840.10045.4.3.2\x00https://2.5.29.37/gate\x001.9.4.1\x002.31.50.67"), nil)
	ips := map[string]bool{}
	for _, ioc := range iocs {
		if ioc.Type == IOCTypeIPv4 {
			ips[ioc.Value] = true
		}
	}
	if len(ips) != 3 || !ips["2.5.29.37"] || !ips["1.9.4.1"] || !ips["2.31.50.67"] {
		t.Fatalf("OID noise or endpoint loss: %v", ips)
	}
}
