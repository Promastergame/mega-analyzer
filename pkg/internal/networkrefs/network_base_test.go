package networkrefs

import "testing"

func TestBareNetworkBaseIsContextButExplicitEndpointIsNot(t *testing.T) {
	for _, value := range []string{"113.0.0.0", "120.0.0.0", "121.0.0.0", "192.0.0.0"} {
		if role := ReferenceOnlyNetworkRole(value); role != NetworkBaseReferenceRole {
			t.Errorf("bare network/version constant %q role=%q", value, role)
		}
	}
	for _, value := range []string{"113.0.0.1", "113.0.1.0", "https://113.0.0.0/", "http://120.0.0.0:8080/api", "121.0.0.0:443"} {
		if role := ReferenceOnlyNetworkRole(value); role != "" {
			t.Errorf("independent endpoint %q suppressed as %q", value, role)
		}
	}
	for _, value := range []string{"0.0.0.0", "127.0.0.0", "10.0.0.0"} {
		if role := ReferenceOnlyNetworkRole(value); role != "Local address reference" {
			t.Errorf("local address %q lost its original role: %q", value, role)
		}
	}
}
