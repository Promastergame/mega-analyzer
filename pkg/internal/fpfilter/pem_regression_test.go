package fpfilter

import (
	"encoding/base64"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestSecretValidatorRequiresPEMBody(t *testing.T) {
	v := NewSecretValidator()
	if got := v.Validate(&types.Match{Text: "-----BEGIN RSA PRIVATE KEY-----"}); got.IsReal {
		t.Fatalf("PEM parser constant confirmed as a credential: %+v", got)
	}
	body := base64.StdEncoding.EncodeToString(make([]byte, 64))
	if got := v.Validate(&types.Match{Text: "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----"}); !got.IsReal || got.FormatName != "private_key_block" {
		t.Fatalf("embedded private-key material lost: %+v", got)
	}
}
