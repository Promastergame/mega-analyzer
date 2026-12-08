package secrets

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestPrivateKeyMaterialRequiresMatchingEnvelopeAndBody(t *testing.T) {
	body := base64.StdEncoding.EncodeToString(make([]byte, 64))
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"-----BEGIN RSA PRIVATE KEY-----", false},
		{"-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----", false},
		{"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", false},
		{"-----BEGIN RSA PRIVATE KEY-----\n" + body + "\n-----END EC PRIVATE KEY-----", false},
		{"-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----", true},
		{`"-----BEGIN RSA PRIVATE KEY-----\n` + body + `\n-----END RSA PRIVATE KEY-----"`, true},
	} {
		if got := len(PrivateKeyBlocks(tc.text, 100)) > 0; got != tc.want {
			t.Errorf("body=%v want=%v for %q", got, tc.want, tc.text)
		}
		if got := VerifyStructure("secret/private-key", tc.text).Verified; got != tc.want {
			t.Errorf("verification=%v want=%v for %q", got, tc.want, tc.text)
		}
		found := false
		for _, f := range DetectProviders(tc.text, "") {
			found = found || f.RuleID == "secret/private-key"
			if f.RuleID == "secret/private-key" && !strings.Contains(f.Value, "-----END ") {
				t.Fatal("provider emitted a delimiter instead of the complete envelope")
			}
		}
		if found != tc.want {
			t.Errorf("provider=%v want=%v for %q", found, tc.want, tc.text)
		}
	}
}
