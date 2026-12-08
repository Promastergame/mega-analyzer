package addresssyntax

import (
	"bytes"
	"strings"
	"testing"
)

func TestObfuscatedOIDBranchRequiresRegisterAndRootEvidence(t *testing.T) {
	for _, value := range []string{"1.9.4.1", "2.5.1.1", "3.1.2.1"} {
		body := `.method static constructor <clinit>()V
    new-instance v0, LrenamedOid;
    const-string v1, "2.16.840.1.113719"
    invoke-direct {v0, v1}, LrenamedOid;-><init>(Ljava/lang/String;)V
    const-string v2, "` + value + `"
    invoke-virtual {v0, v2}, LrenamedOid;->branch(Ljava/lang/String;)LrenamedOid;
    return-void
.end method`
		for _, tc := range []struct {
			text string
			want bool
		}{
			{body, true},
			{strings.Replace(body, "{v0, v2}", "{v0, v3}", 1), false},
			{strings.Replace(body, "2.16.840.1.113719", "8.209.228.15", 1), false},
			{strings.Replace(body, "branch(Ljava/lang/String;)LrenamedOid;", "connect(Ljava/lang/String;)LrenamedOid;", 1), false},
		} {
			data := []byte(tc.text)
			start := bytes.Index(data, []byte(value))
			if got := IsOIDReference(data, start, start+len(value)); got != tc.want {
				t.Fatalf("%s got OID=%v want %v\n%s", value, got, tc.want, tc.text)
			}
		}
		for _, endpoint := range []string{value, "http://" + value + "/gate", value + ":8443"} {
			data := []byte(endpoint)
			start := bytes.Index(data, []byte(value))
			if IsOIDReference(data, start, start+len(value)) {
				t.Fatalf("endpoint lost without semantic witness: %s", endpoint)
			}
		}
	}
}
