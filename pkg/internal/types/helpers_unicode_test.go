package types

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateStringPreservesUnicodeRuneBoundary(t *testing.T) {
	text := "const-string v0, \"" + strings.Repeat("محاكيЖ🙂", 20)
	for limit := 4; limit < len(text); limit++ {
		got := TruncateString(text, limit)
		if !utf8.ValidString(got) || len(got) > limit || !strings.HasSuffix(got, "...") {
			t.Fatalf("limit %d produced %q", limit, got)
		}
	}
}
