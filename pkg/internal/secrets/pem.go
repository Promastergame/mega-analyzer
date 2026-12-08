package secrets

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// PEMPrivateKeyPattern requires both delimiters and a body. The structural
// check below also requires matching labels and a nonempty base64 payload.
// Escaped newlines cover Java/Smali/JSON string literals without shifting offsets.
const PEMPrivateKeyPattern = `-----BEGIN ((?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY)-----((?:[A-Za-z0-9+/= \t\r\n]|\\[nr])+)-----END ((?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY)-----`

var pemPrivateKeyRE = regexp.MustCompile(PEMPrivateKeyPattern)

// PrivateKeyBlocks returns locations of complete PEM envelopes containing at
// least 32 decoded bytes. It establishes embedded material, not validity or use
// of a cryptographic key. A parser's BEGIN/END constants alone never qualify.
func PrivateKeyBlocks(text string, limit int) [][]int {
	var blocks [][]int
	for _, loc := range pemPrivateKeyRE.FindAllStringSubmatchIndex(text, limit) {
		if text[loc[2]:loc[3]] != text[loc[6]:loc[7]] {
			continue
		}
		body := strings.NewReplacer(`\r`, "", `\n`, "", "\r", "", "\n", "", "\t", "", " ", "").Replace(text[loc[4]:loc[5]])
		decoded, err := base64.StdEncoding.DecodeString(body)
		if err != nil || len(decoded) < 32 {
			continue
		}
		blocks = append(blocks, loc[:2])
	}
	return blocks
}
