package sastrules

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/matcher"
)

func allRulesWithoutAnchorFiltering(engine *Engine) *Engine {
	all := *engine
	all.anchorAC = nil
	all.unanchored = make([]int, len(engine.rules))
	for i := range all.unanchored {
		all.unanchored[i] = i
	}
	return &all
}

func containsRuleAnchor(data []byte, anchors []string) bool {
	for _, anchor := range anchors {
		if bytes.Contains(data, []byte(anchor)) {
			return true
		}
	}
	return len(anchors) == 0
}

func TestAlternativeAnchorFilteringMatchesAllRuleEvaluation(t *testing.T) {
	rules := []Rule{
		{ID: "different_branches", PatternType: PatRegex, Pattern: `alpha[0-9]+|beta[0-9]+`},
		{ID: "rule_or", PatternType: PatRegexOr, Patterns: []string{`alpha[0-9]+`, `beta[0-9]+`}},
		{ID: "nested", PatternType: PatRegex, Pattern: `(?:alpha|beta).*(?:gamma|delta)`},
		{ID: "optional", PatternType: PatRegex, Pattern: `(?:alpha|beta)?[0-9]+`},
		{ID: "optional_branch", PatternType: PatRegex, Pattern: `alpha[0-9]+|[A-Z]+`},
		{ID: "zero_repeat", PatternType: PatRegex, Pattern: `(?:alpha|beta){0,3}[0-9]+`},
		{ID: "required_repeat", PatternType: PatRegex, Pattern: `(?:alpha|beta){1,3}[0-9]+`},
		{ID: "plus", PatternType: PatRegex, Pattern: `(?:alpha|beta)+[0-9]+`},
		{ID: "folded", PatternType: PatRegex, Pattern: `(?i)alpha|beta`},
		{ID: "mixed_fold", PatternType: PatRegex, Pattern: `(?i:alpha).*RequiredTail`},
		{ID: "folded_or", PatternType: PatRegexOr, Patterns: []string{`alpha`, `(?i)beta`}},
		{ID: "unicode", PatternType: PatRegex, Pattern: `(?:пароль|秘密键)`},
		{ID: "folded_unicode", PatternType: PatRegex, Pattern: `(?i)kelvin|longs`},
		{ID: "invalid_utf8", PatternType: PatRegex, Pattern: `\x{FFFD}XYZ`},
		{ID: "newline", PatternType: PatRegex, Pattern: `\b(?:first\nline|second\nline)`},
		{ID: "and", PatternType: PatRegexAnd, Patterns: []string{`[0-9]+`, `alpha|beta`}},
		{ID: "and_not", PatternType: PatRegexAndNot, Patterns: []string{`alpha|beta`, `[0-9]+`}, NotPatterns: []string{`forbidden`}},
		{ID: "and_or", PatternType: PatRegexAndOr, First: `alpha|beta`, Second: []string{`gamma`, `delta`}},
		{ID: "and_or_second", PatternType: PatRegexAndOr, First: `(?i)alpha`, Second: []string{`gamma`, `delta`}},
	}
	for i := range rules {
		rules[i].Severity = "high"
		rules[i].Title = rules[i].ID
	}
	engine := NewEngineFromRuleSets([]RuleSet{{Name: "anchor_parity", Rules: rules}})
	all := allRulesWithoutAnchorFiltering(engine)
	inputs := [][]byte{
		[]byte("irrelevant input"), []byte("alpha123"), []byte("beta456"), []byte("beta42 delta"),
		[]byte("alpha beta gamma delta 123"), []byte("123"), []byte("ABC"), []byte("ALPHA BETA"),
		[]byte("aLpHa RequiredTail"), []byte("beta456 forbidden"), []byte("first\nline"), []byte("second\nline"),
		[]byte("пароль"), []byte("秘密键"), []byte("KELVIN longſ"), []byte("replacement �XYZ"),
		{0xff, 'X', 'Y', 'Z'}, nil,
	}
	for i, data := range inputs {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			if got, want := engine.scanFile("Example.java", data), all.scanFile("Example.java", data); !reflect.DeepEqual(got, want) {
				t.Fatalf("prefilter changed matches/order/coordinates for %q:\ngot %#v\nwant %#v", data, got, want)
			}
			for j := range engine.rules {
				rule := &engine.rules[j]
				if _, matched := rule.firstMatch(data); matched && !containsRuleAnchor(data, guaranteedRuleAnchors(rule)) {
					t.Fatalf("rule %s matched %q without any anchor %q", rule.src.ID, data, guaranteedRuleAnchors(rule))
				}
			}
		})
	}
}

func TestAlternativeAnchorsCoverEachBranchAndFallBack(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    []string
	}{
		{`\b(?:alpha|beta)[0-9]+`, []string{"alpha", "beta"}},
		{`(?:alpha|beta)?[0-9]+`, nil},
		{`alpha|[A-Z]+`, nil},
		{`(?i)alpha|beta`, nil},
		{`\x{FFFD}XYZ`, nil},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			got := requiredRegexAnchors(regexp.MustCompile(tc.pattern))
			if !slices.Equal(got, tc.want) {
				t.Fatalf("anchors = %q, want %q", got, tc.want)
			}
		})
	}
	patterns := make([]string, maxRuleAnchors+1)
	for i := range patterns {
		patterns[i] = fmt.Sprintf("%02d/needle", i)
	}
	compiled, ok := compileRule("limit", Rule{PatternType: PatRegexOr, Patterns: patterns})
	if !ok {
		t.Fatal("fixture compilation failed")
	}
	if anchors := guaranteedRuleAnchors(&compiled); len(anchors) != 0 {
		t.Fatalf("oversized alternative set did not fall back: %q", anchors)
	}
}

func TestEmbeddedAlternativeRulesHaveCompleteAnchorConditions(t *testing.T) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"android_ssl_pinning", "android_hardcoded", "api_passkeys"} {
		found := false
		for i := range engine.rules {
			rule := &engine.rules[i]
			if rule.src.ID == id {
				found = true
				if anchors := guaranteedRuleAnchors(rule); len(anchors) == 0 {
					t.Fatalf("expensive alternative rule %s remained unfiltered", id)
				}
			}
		}
		if !found {
			t.Fatalf("rule %s not found", id)
		}
	}
	t.Logf("rules=%d anchored=%d unanchored=%d", len(engine.rules), len(engine.rules)-len(engine.unanchored), len(engine.unanchored))
	// Compare the full embedded corpus with filtering disabled over varied IR,
	// keeping all existing precision/observation handling in the oracle.
	all := allRulesWithoutAnchorFiltering(engine)
	for _, source := range []string{
		`.class public Lexample/Probe;\n.method public value()I\nconst/4 v0, 0x1\nreturn v0\n.end method`,
		`password = "value"; username = "alice"; secret = "token";`,
		`CertificatePinner.Builder().add("example", "sha256/value");`,
		`CredentialManager.create(context); GetPublicKeyCredentialOption();`,
		`const-string v0, "AIza12345678901234567890123456789012345"`,
		strings.Repeat(".class public Ltest/Pad;\nreturn-void\n", 16),
	} {
		data := []byte(source)
		if got, want := engine.scanFile("Example.java", data), all.scanFile("Example.java", data); !reflect.DeepEqual(got, want) {
			t.Fatalf("embedded results differ for %q:\ngot %#v\nwant %#v", source, got, want)
		}
	}
}

func FuzzRequiredRegexAnchorsNeverRejectMatch(f *testing.F) {
	for _, seed := range [][2]string{
		{`alpha|beta`, "beta"}, {`(?:alpha|beta)?`, ""}, {`(?i)kelvin`, "KELVIN"},
		{`\x{FFFD}XYZ`, "\xffXYZ"}, {`(?:first\nline|second\nline)`, "second\nline"},
		{`(?:alpha|beta){1,3}[0-9]`, "betabeta2"}, {`пароль|秘密键`, "秘密键"},
	} {
		f.Add(seed[0], []byte(seed[1]))
	}
	f.Fuzz(func(t *testing.T, pattern string, data []byte) {
		if len(pattern) > 1024 || len(data) > 4096 {
			t.Skip()
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return
		}
		anchors := requiredRegexAnchors(re)
		if re.Match(data) && !containsRuleAnchor(data, anchors) {
			t.Fatalf("regex %q matches %q without any anchor %q", pattern, data, anchors)
		}
	})
}

// Build the previous prefix-only index over the same compiled rule objects.
// Keeping its selection logic separate makes this an independent baseline for
// the new alternative index, without timing regex compilation or DEX decoding.
func prefixOnlyAnchorEngine(engine *Engine) *Engine {
	legacy := *engine
	legacy.anchorAC = nil
	legacy.anchorToRules = make(map[int][]int)
	legacy.unanchored = nil
	index := make(map[string]int)
	var anchors []string
	for ruleIndex := range legacy.rules {
		anchor := legacy.rules[ruleIndex].anchor
		if anchor == "" {
			legacy.unanchored = append(legacy.unanchored, ruleIndex)
			continue
		}
		anchorIndex, ok := index[anchor]
		if !ok {
			anchorIndex = len(anchors)
			index[anchor] = anchorIndex
			anchors = append(anchors, anchor)
		}
		legacy.anchorToRules[anchorIndex] = append(legacy.anchorToRules[anchorIndex], ruleIndex)
	}
	if len(anchors) > 0 {
		legacy.anchorAC = matcher.NewAhoCorasick(anchors)
	}
	return &legacy
}

type anchorBenchmarkClass struct {
	file string
	ir   []byte
}

func realDEXAnchorBenchmarkSample(tb testing.TB) []anchorBenchmarkClass {
	tb.Helper()
	path := os.Getenv("MEGA_BENCH_APK")
	if path == "" {
		tb.Skip("MEGA_BENCH_APK not set")
	}
	selected := os.Getenv("MEGA_BENCH_DEX")
	if selected == "" {
		selected = "classes3.dex"
	}
	z, err := zip.OpenReader(path)
	if err != nil {
		tb.Fatal(err)
	}
	defer z.Close()
	var data []byte
	for _, entry := range z.File {
		if entry.Name != selected {
			continue
		}
		r, err := entry.Open()
		if err != nil {
			tb.Fatal(err)
		}
		data, err = io.ReadAll(io.LimitReader(r, (16<<20)+1))
		r.Close()
		if err != nil || len(data) > 16<<20 {
			tb.Fatalf("read %s: size=%d error=%v", selected, len(data), err)
		}
		break
	}
	if len(data) == 0 {
		tb.Fatalf("DEX %s not found", selected)
	}
	p, err := apkloader.ParseDEXLazy(context.Background(), data)
	if err != nil {
		tb.Fatal(err)
	}
	defer p.Close()
	var classes []anchorBenchmarkClass
	stop := errors.New("benchmark sample complete")
	err = p.WalkClassIRBytes(context.Background(), func(className string, ir []byte) error {
		file := selected + "!/smali/" + strings.TrimSuffix(strings.TrimPrefix(className, "L"), ";") + ".smali"
		classes = append(classes, anchorBenchmarkClass{file, ir})
		if len(classes) >= 128 {
			return stop
		}
		return nil
	})
	if err != nil && !errors.Is(err, stop) {
		tb.Fatal(err)
	}
	return classes
}

var alternativeAnchorBenchmarkSink int

func BenchmarkSASTAlternativeAnchorsRealAPK(b *testing.B) {
	classes := realDEXAnchorBenchmarkSample(b)
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		b.Fatal(err)
	}
	legacy := prefixOnlyAnchorEngine(engine)
	var size int64
	for _, class := range classes {
		size += int64(len(class.ir))
		got, want := engine.scanFile(class.file, class.ir), legacy.scanFile(class.file, class.ir)
		if !reflect.DeepEqual(got, want) {
			b.Fatalf("prefilter changed full matches for %s:\ngot %#v\nwant %#v", class.file, got, want)
		}
	}
	for _, implementation := range []struct {
		name   string
		engine *Engine
	}{
		{"prefix_only", legacy},
		{"alternatives", engine},
	} {
		b.Run(implementation.name, func(b *testing.B) {
			current := implementation.engine
			b.Logf("classes=%d IR_bytes=%d rules=%d anchored_rules=%d unanchored_rules=%d anchor_literals=%d", len(classes), size, len(current.rules), len(current.rules)-len(current.unanchored), len(current.unanchored), len(current.anchorToRules))
			b.ReportAllocs()
			b.SetBytes(size)
			for b.Loop() {
				for _, class := range classes {
					alternativeAnchorBenchmarkSink += len(current.scanFile(class.file, class.ir))
				}
			}
		})
	}
}
