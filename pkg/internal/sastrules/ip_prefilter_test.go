package sastrules

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
)

func TestIPDisclosurePrefilterRetainsEveryRegexCandidate(t *testing.T) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	var rule *compiledRule
	for i := range engine.rules {
		if engine.rules[i].src.ID == ipDisclosureRuleID {
			rule = &engine.rules[i]
			break
		}
	}
	if rule == nil || rule.pattern == nil {
		t.Fatal("missing IPv4 rule")
	}
	rng := rand.New(rand.NewSource(429))
	for i := 0; i < 1000; i++ {
		prefix, suffix := make([]byte, rng.Intn(50)), make([]byte, rng.Intn(50))
		_, _ = rng.Read(prefix)
		_, _ = rng.Read(suffix)
		quad := fmt.Sprintf("%d.%d.%d.%d", rng.Intn(256), rng.Intn(256), rng.Intn(256), rng.Intn(256))
		data := append(prefix, []byte(" "+quad+" ")...)
		data = append(data, suffix...)
		if !rule.pattern.Match(data) {
			t.Fatalf("fixture has no IPv4 match: %q", data)
		}
		if !hasIPv4QuadCandidate(data) {
			t.Fatalf("IPv4 prefilter lost regex candidate: %q", data)
		}
	}
}

func TestIPDisclosurePrefilterBoundaries(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{"", false}, {".method m1()V\n.registers 4\nconst/4 v0, 0x0", false},
		{"1.2.3", false}, {"1.2.3.", false}, {"1.2..3.4", false},
		{"1.2.x3.4", false}, {"1.2.3.4", true}, {"http://8.8.4.4:443/", true},
		{"255.255.255.255", true}, {"0000.9999.2.3", true}, {"1.2.840.10045.4.3.2", true},
		{"1.2.3\n4.5.6", false}, {"1.2.3\x004.5.6", false},
	} {
		if got := hasIPv4QuadCandidate([]byte(tc.input)); got != tc.want {
			t.Errorf("input %q: got %v, want %v", tc.input, got, tc.want)
		}
	}
}

var ipDisclosurePrefilterBenchmarkSink []int

func BenchmarkIPDisclosurePrefilter(b *testing.B) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		b.Fatal(err)
	}
	var rule *compiledRule
	for i := range engine.rules {
		if engine.rules[i].src.ID == ipDisclosureRuleID {
			rule = &engine.rules[i]
			break
		}
	}
	if rule == nil {
		b.Fatal("missing IPv4 rule")
	}
	data := bytes.Repeat([]byte(".method public m1()I\n .registers 4\n const/4 v0, 0x0\n return v0\n.end method\n"), 64)
	for _, filtered := range []bool{false, true} {
		name := "legacy"
		if filtered {
			name = "filtered"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for i := 0; i < b.N; i++ {
				if filtered {
					ipDisclosurePrefilterBenchmarkSink = findRealIP(rule.pattern, data)
				} else {
					_ = vpnCtxRe.Match(data)
					ipDisclosurePrefilterBenchmarkSink = nil
					if hits := rule.pattern.FindAllIndex(data, 100); len(hits) > 0 {
						b.Fatal("benchmark input unexpectedly contains IPv4")
					}
				}
			}
		})
	}
}
