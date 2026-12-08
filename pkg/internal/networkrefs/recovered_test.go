package networkrefs

import (
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestRecoveredReferenceRoleUsesExactCalculationAndExistingPolicies(t *testing.T) {
	for _, tc := range []struct {
		name, value, source, explicit, want string
	}{
		{"homepage", "https://tenant.example.es/", "pure_static_call: Lapp/Decoder;->decode()Ljava/lang/String;", "", "Web reference from configuration"},
		{"arbitrary path", "https://tenant.example.es/telemetry/v3", "pure_static_prefix: concrete prefix; selected return unverified", "", "Configuration endpoint candidate"},
		{"php path", "http://198.51.100.18/private/error.php", "pure_static_call: concrete prefix; selected return unverified", "", "Configuration endpoint candidate"},
		{"custom port", "https://tenant.example.es:8443/", "pure_static_call: decoder", "", "Configuration endpoint candidate"},
		{"websocket", "wss://tenant.example.es/", "pure_static_call: decoder", "", "Configuration endpoint candidate"},
		{"explicit request", "https://tenant.example.es/", "pure_static_call: decoder", "C2 / Exfil candidate", "C2 / Exfil candidate"},
		{"explicit lure", "https://tenant.example.es/page", "pure_static_call: decoder", "Decoy / Lure Target", "Decoy / Lure Target"},
		{"HTML dependency", "https://tenant.example.es/85", "static_asset_decryption: assets/page.html", "", "Static asset reference"},
		{"diagnostic", "https://issuetracker.google.com/issues/new?component=413107&template=1096568", "pure_static_call: decoder", "", SDKDocumentationReferenceRole},
		{"IP lookup", "https://ifconfig.me/ip", "pure_static_prefix: decoder", "", ExternalIPLookupRole},
		{"unknown provenance", "https://tenant.example.es/page", "unknown decoder", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ref := types.NetworkReference{URL: tc.value, Source: tc.source, Role: tc.explicit, Recovered: true}
			if got := RecoveredReferenceRole(ref); got != tc.want {
				t.Fatalf("role=%q, want %q", got, tc.want)
			}
		})
	}
}
