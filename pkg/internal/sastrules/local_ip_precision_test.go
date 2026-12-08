package sastrules

import "testing"

func TestIPDisclosureLocalRangesAreConfiguration(t *testing.T) {
	eng, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	var rule *compiledRule
	for i := range eng.rules {
		if eng.rules[i].src.ID == ipDisclosureRuleID {
			rule = &eng.rules[i]
			break
		}
	}
	if rule == nil {
		t.Fatal("missing IP rule")
	}
	for _, tc := range []struct {
		text string
		want bool
	}{
		{`<routes>10.0.0.0 127.0.0.1 172.16.0.0 192.168.0.0</routes>`, false},
		{`<address>169.254.1.1</address>`, false},
		{`<address>172.32.0.1</address>`, true},
		{`<address>10.0.0.1 http://185.220.101.34/gate</address>`, true},
	} {
		if got := rule.match([]byte(tc.text)); got != tc.want {
			t.Errorf("%q: IP disclosure=%v want %v", tc.text, got, tc.want)
		}
	}
}
