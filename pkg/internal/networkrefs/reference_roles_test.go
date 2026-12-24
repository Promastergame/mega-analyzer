package networkrefs

import "testing"

func TestReferenceOnlyNetworkRoleRecoveredStageContext(t *testing.T) {
	for _, tt := range []struct{ value, role string }{
		{"https://issuetracker.google.com/issues/new?component=413107&template=1096568", SDKDocumentationReferenceRole},
		{"issuetracker.google.com", SDKDocumentationReferenceRole},
		{"https://retouch.page.link/Best", FirebaseDynamicLinkRole},
		{"retouch.page.link", FirebaseDynamicLinkRole},
		{"https://www.w3.org/2001/XMLSchema", SDKDocumentationReferenceRole},
		{"http://xmlpull.org/v1/doc/features.html", SDKDocumentationReferenceRole},
		{"http://xmlpull.org/v1/doc/features.html#process-namespaces", SDKDocumentationReferenceRole},
		{"http://www.w3.org/ns/ttml#parameter", SDKDocumentationReferenceRole},
		{"xmlpull.org", SDKDocumentationReferenceRole},
		{"https://ns.adobe.com/xap/1.0/", SDKDocumentationReferenceRole},
		{"https://developer.android.com/training/articles/direct-boot", SDKDocumentationReferenceRole},
		{"https://developer.android.com/build/agp-upgrade-assistant", SDKDocumentationReferenceRole},
		{"https://developer.apple.com/documentation/swift", SDKDocumentationReferenceRole},
		{"https://developers.google.com/identity", SDKDocumentationReferenceRole},
		{"https://youtrack.jetbrains.com/issue/KT-55980", SDKDocumentationReferenceRole},
		{"https://issuetracker.google.com/issues/12345", SDKDocumentationReferenceRole},
		{"https://support.google.com/accounts/answer/32050", SDKDocumentationReferenceRole},
		{"https://support.google.com/dfp_premium/answer/7160685#push", SDKDocumentationReferenceRole},
		{"https://aomedia.org/av1/", SDKDocumentationReferenceRole},
		{"https://tizen.org/developer", SDKDocumentationReferenceRole},
		{"http://tizen.org/system/model_name", SDKDocumentationReferenceRole},
		{"http://tizen.org/feature/platform.version", SDKDocumentationReferenceRole},
		{"https://www.bing.com/", "Generic web reference"},
		{"google.com", "Generic web reference"},
		{"play.google.com", GooglePlatformReferenceRole},
		{"facebook.com", "Generic web reference"},
		{"twitter.com", "Generic web reference"},
		{"youtube.com", "Generic web reference"},
		{"doubleclick.net", "Generic web reference"},
		{"googlesyndication.com", "Generic web reference"},
		{"adservice.google.com", GooglePlatformReferenceRole},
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
		"https://retouch.page.link/Best?link=https://attacker.example/payload",
		"https://retouch.page.link:8443/Best", "https://retouch.page.link.actor.example/Best",
		"https://developer.android.com/collect?token=secret",
		"https://developer.android.com/api/upload", "https://developer.apple.com/api/upload",
		"https://developers.google.com/collect?data=otp", "https://support.google.com/accounts/api?token=secret",
		"https://youtrack.jetbrains.com/api/upload", "https://tizen.org/api/upload?data=secret",
		"https://developer.android.com.actor.example/guide/start",
		"http://tizen.org/system/controller", "http://tizen.org/feature/upload",
		"https://www.w3.org/api/upload#parameter", "https://support.google.com/dfp_premium/upload#push",
		"https://www.w3.org/ns/ttml?otp=secret#parameter", "https://api.ipify.org/#secret",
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

func TestReferenceContextRetainsDocsAndFirebaseLinksAsNonIOCContext(t *testing.T) {
	for _, value := range []string{
		"https://retouch.page.link/Best",
		"https://www.w3.org/2001/XMLSchema",
		"https://ns.adobe.com/xap/1.0/",
		"https://developer.android.com/training/articles/direct-boot",
		"https://developer.apple.com/documentation/swift",
		"https://developers.google.com/identity",
		"https://youtrack.jetbrains.com/issue/KT-55980",
		"https://issuetracker.google.com/issues/12345",
		"https://support.google.com/accounts/answer/32050",
		"https://aomedia.org/av1/",
		"https://tizen.org/developer",
	} {
		for _, sdk := range []bool{false, true} {
			if omit, role := ReferenceContext(value, sdk); omit || role == "" {
				t.Errorf("expected retained context reference for sdk=%v %s, got omit=%v role=%q", sdk, value, omit, role)
			}
		}
	}
	for _, value := range []string{
		"https://retouch.page.link/Best?link=https://attacker.example/payload",
		"https://developer.android.com/collect?token=secret",
		"https://support.google.com/accounts/api?token=secret",
	} {
		if omit, role := ReferenceContext(value, true); omit || role != "" {
			t.Errorf("query endpoint was hidden as context: %s omit=%v role=%q", value, omit, role)
		}
	}
}

func TestReferenceRolesSlf4jAndAmazonRoot(t *testing.T) {
	for _, tt := range []struct{ value, role string }{
		{"www.slf4j.org", SDKDocumentationReferenceRole},
		{"https://www.slf4j.org/codes.html#StaticLoggerBinder", SDKDocumentationReferenceRole},
		{"slf4j.org", SDKDocumentationReferenceRole},
		{"www.amazon.com", SDKDocumentationReferenceRole},
		{"amazon.com", SDKDocumentationReferenceRole},
		{"https://www.amazon.com/", SDKDocumentationReferenceRole},
		{"http://www.amazon.com/gp/mas/get-appstore/android/ref=mas_mx_mba_iap_dl", SDKDocumentationReferenceRole},
	} {
		if got := ReferenceOnlyNetworkRole(tt.value); got != tt.role {
			t.Errorf("ReferenceOnlyNetworkRole(%q) = %q, want %q", tt.value, got, tt.role)
		}
	}
	for _, value := range []string{
		"https://www.slf4j.org/collect?data=secret",
		"https://www.slf4j.org/api/upload",
		"https://www.amazon.com/api/upload?token=secret",
		"https://www.amazon.com/gp/product/B000000000",
		"https://www.amazon.com:8443/",
	} {
		if role := ReferenceOnlyNetworkRole(value); role != "" {
			t.Errorf("non-root/query endpoint %q downgraded to %q", value, role)
		}
	}
	if omit, role := ReferenceContext("https://www.slf4j.org/codes.html#StaticLoggerBinder", false); omit || role != SDKDocumentationReferenceRole {
		t.Errorf("slf4j context = (%v,%q), want retained documentation reference", omit, role)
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
