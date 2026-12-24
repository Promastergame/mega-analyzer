package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestIPv4CertificateOIDsDoNotHideOrdinaryAddresses(t *testing.T) {
	ctx, fa := qualityContext("Crypto.smali", `const-string v0, "2.5.29.37"
const-string v1, "2.5.4.3"
const-string v2, "1.3.36.3"
const-string v3, "1.2.840.10045.4.3.2"
const-string v4, "2.31.50.67"
const-string v5, "1.9.4.1"
const-string v6, "2.5.29.37:8443"`, types.FileTypeSmali)
	NewThreatIndicatorsDetector().detectIPv4(ctx, NewFileSignals(ctx.Path), fa)
	if len(fa.Matches) != 3 {
		t.Fatalf("OID noise or real endpoint loss: %+v", fa.Matches)
	}
	for _, m := range fa.Matches {
		if m.Text != "2.31.50.67" && m.Text != "1.9.4.1" && m.Text != "2.5.29.37" {
			t.Fatalf("certificate OID became network inventory: %+v", m)
		}
	}
}
