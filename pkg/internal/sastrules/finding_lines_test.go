package sastrules

import "testing"

func TestSummarizedSecretsRetainSourceLines(t *testing.T) {
	r := &Report{Matches: []Match{
		{RuleID: "secret_firebase_db_url", File: "res/values/strings.xml", Line: 76, Severity: SevInfo},
		{RuleID: "secret_google_api_key", File: "res/values/strings.xml", Line: 78, Severity: SevInfo},
	}}
	got := SummarizeFindings(r)
	if len(got) != 2 || got[0].Line != 76 || got[1].Line != 78 {
		t.Fatalf("summarization discarded exact witness lines: %+v", got)
	}
}
