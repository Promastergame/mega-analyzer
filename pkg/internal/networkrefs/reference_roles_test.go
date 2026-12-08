package networkrefs

import "testing"

func TestReferenceOnlyNetworkRoleRecoveredStageContext(t *testing.T) {
	for _, tt := range []struct{ value, role string }{
		{"https://issuetracker.google.com/issues/new?component=413107&template=1096568", SDKDocumentationReferenceRole},
		{"issuetracker.google.com", SDKDocumentationReferenceRole},
		{"https://www.bing.com/", "Generic web reference"},
		{"google.com", "Generic web reference"},
		{"play.google.com", "Generic web reference"},
		{"facebook.com", "Generic web reference"},
		{"twitter.com", "Generic web reference"},
		{"youtube.com", "Generic web reference"},
		{"doubleclick.net", "Generic web reference"},
		{"googlesyndication.com", "Generic web reference"},
		{"adservice.google.com", "Generic web reference"},
		{"https://api.ipify.org", ExternalIPLookupRole},
		{"https://api.ipify.org/?format=json", ExternalIPLookupRole},
		{"http://checkip.amazonaws.com", ExternalIPLookupRole},
		{"https://icanhazip.com", ExternalIPLookupRole},
		{"https://ifconfig.me/ip", ExternalIPLookupRole},
		{"10.111.222.1", "Local address reference"},
		{"10.111.222.2", "Local address reference"},
		{"172.16.1.1", "Local address reference"},
		{"192.168.1.1", "Local address reference"},
		{"fd00::1", "Local address reference"},
		{"http://10.111.222.1/", "Local address reference"},
		{"https://192.168.1.1:443/", "Local address reference"},
		{"http://127.0.0.1:3000/test", "Local address reference"},
		{"http://0.0.0.0:5000/health", "Local address reference"},
		{"http://10.0.2.2:8080/api", LocalEmulatorAddressRole},
		{"127.0.0.1:3000", "Local address reference"},
		{"[::1]:3000", "Local address reference"},
		{"10.0.2.2:8080", LocalEmulatorAddressRole},
		{"10.0.2.2", LocalEmulatorAddressRole},
		{"1.1.1.1", PublicDNSResolverReferenceRole},
		{"8.8.8.8", PublicDNSResolverReferenceRole},
		{"9.9.9.9", PublicDNSResolverReferenceRole},
		{"2001:4860:4860::8888", PublicDNSResolverReferenceRole},
		{"2606:4700:4700::1111", PublicDNSResolverReferenceRole},
		{"https://dns.google/dns-query", PublicDNSResolverReferenceRole},
	} {
		t.Run(tt.value, func(t *testing.T) {
			if got := ReferenceOnlyNetworkRole(tt.value); got != tt.role {
				t.Fatalf("role = %q, want %q", got, tt.role)
			}
			if omit, role := ReferenceContext(tt.value, false); omit || role != tt.role {
				t.Fatalf("context = (%v, %q), want retained (%q)", omit, role, tt.role)
			}
		})
	}
}

func TestReferenceOnlyNetworkRoleDoesNotWhitelistIndependentEndpoints(t *testing.T) {
	for _, value := range []string{
		"https://api.telegram.org/bot123/sendMessage", "https://controller.example/api",
		"https://issuetracker.google.com/issues/new?component=413107&data=otp",
		"https://issuetracker.google.com/issues/new?component=https://actor.example",
		"https://issuetracker.google.com/upload", "https://issuetracker.google.com.evil.test/issues/new",
		"https://google.com:8443/", "https://google.com@actor.example/", "https://actor@google.com/",
		"https://google.com/collect?otp=123", "https://www.bing.com/?data=otp",
		"https://tenant.amazonaws.com/", "https://checkip.amazonaws.com.evil.test/",
		"https://api.ipify.org/collect", "https://api.ipify.org/?format=json&data=otp",
		"https://ifconfig.me/ip?token=secret", "https://icanhazip.com:4443/",
		"https://1.1.1.1/upload", "https://1.1.1.1:8443/", "https://dns.google/dns-query?dns=payload",
		"203.0.113.42", "172.32.1.1", "1.1.1.1:8443",
		"http://10.0.2.20:8080/api", "http://10.111.222.1/control", "http://192.168.1.1:8080/",
		"https://172.16.1.1/?otp=secret", "http://[fd00::1]/api", "10.111.222.1:8080",
	} {
		if role := ReferenceOnlyNetworkRole(value); role != "" {
			t.Errorf("independent endpoint %q downgraded to %q", value, role)
		}
	}
}

func TestSSHProtocolIdentifiersAreNotBlanketEmailDomainSuppression(t *testing.T) {
	for _, value := range []string{"auth-agent@openssh.com", "auth-agent-req@openssh.com", "hardlink@openssh.com", "keepalive@jcraft.com", "no-more-sessions@openssh.com", "posix-rename@openssh.com", "statvfs@openssh.com", "zlib@openssh.com"} {
		if !IsSSHProtocolIdentifier(value) {
			t.Errorf("SSH extension not recognized: %q", value)
		}
	}
	for _, value := range []string{"operator@openssh.com", "security@jcraft.com", "operator@ssh.com", "support@ietf.org", "hardlink@openssh.com.actor.example"} {
		if IsSSHProtocolIdentifier(value) {
			t.Errorf("real contact address suppressed: %q", value)
		}
	}
}
