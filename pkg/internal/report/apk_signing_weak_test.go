package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestWeakSigningNotes(t *testing.T) {
	weak := types.APKCertificate{SignatureAlgorithm: "SHA1WithRSA", PublicKeyAlgorithm: "RSA", KeySizeBits: 1024}
	notes := weakSigningNotes(Language("en"), weak)
	joined := strings.Join(notes, "; ")
	if !strings.Contains(joined, "SHA1WithRSA") || !strings.Contains(joined, "1024") {
		t.Fatalf("weak SHA1/RSA1024 cert must be flagged twice: %v", notes)
	}

	strong := types.APKCertificate{SignatureAlgorithm: "SHA256WithRSA", PublicKeyAlgorithm: "RSA", KeySizeBits: 2048}
	if notes := weakSigningNotes(Language("en"), strong); len(notes) != 0 {
		t.Fatalf("strong cert must not be flagged: %v", notes)
	}
}
