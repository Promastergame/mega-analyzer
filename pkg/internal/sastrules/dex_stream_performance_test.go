package sastrules

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/apkloader"
)

// eagerDEXSAST is the previous implementation, retained as an independent
// result/order/source-coordinate oracle and a benchmark baseline.
func eagerDEXSAST(e *Engine, file string, data []byte, sourceClasses map[string]bool) ([]Match, bool, int, error) {
	p, err := apkloader.ParseDEXBytes(data)
	if err != nil {
		return nil, false, 0, fmt.Errorf("%s: DEX source recovery failed: %w", file, err)
	}
	defer p.Close()
	classes := p.GetClasses()
	var matches []Match
	for _, class := range classes {
		if sourceClasses[class.ClassName] {
			continue
		}
		path := file + "!/smali/" + strings.TrimSuffix(strings.TrimPrefix(class.ClassName, "L"), ";") + ".smali"
		matches = append(matches, e.scanFile(path, apkloader.GenerateSmaliClass(class, p))...)
	}
	return matches, true, len(classes), nil
}

func dexStreamFixture(tb testing.TB, count int) []byte {
	tb.Helper()
	dir := tb.TempDir()
	for i := 0; i < count; i++ {
		var src strings.Builder
		fmt.Fprintf(&src, ".class public Lstream/Probe%03d;\n.super Ljava/lang/Object;\n.source \"Probe.java\"\n", i)
		src.WriteString(".method public constructor <init>()V\n.registers 1\ninvoke-direct {p0}, Ljava/lang/Object;-><init>()V\nreturn-void\n.end method\n")
		for m := 0; m < 12; m++ {
			fmt.Fprintf(&src, ".method public get%d()Ljava/lang/String;\n.registers 2\nconst-string v0, \"123\"\nreturn-object v0\n.end method\n", m)
		}
		if i == 0 {
			src.WriteString(".method public static sentinel()V\n.registers 1\nconst-string v0, \"https://control.example/LEFT_PART\"\ninvoke-static {}, Levil/Payload;->load()V\nreturn-void\n.end method\n")
		} else if i == 1 {
			src.WriteString(".method public static sentinel()V\n.registers 1\nconst-string v0, \"RIGHT_PART\"\nreturn-void\n.end method\n")
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("Probe%03d.smali", i)), []byte(src.String()), 0600); err != nil {
			tb.Fatal(err)
		}
	}
	data, _, err := apkloader.AssembleSmaliDirNative(dir, 0)
	if err != nil {
		tb.Fatal(err)
	}
	return data
}

func dexStreamEngine() *Engine {
	return NewEngineFromRuleSets([]RuleSet{{Name: "stream-parity", Rules: []Rule{
		{ID: "class", Severity: "info", PatternType: PatRegex, Pattern: `\.class public Lstream/Probe`},
		{ID: "signature", Severity: "info", PatternType: PatRegex, Pattern: `\.method public static sentinel\(\)V`},
		{ID: "numeric_literal", Severity: "info", PatternType: PatRegex, Pattern: `const-string v0, "123"`},
		{ID: "payload", Severity: "high", PatternType: PatRegex, Pattern: `Levil/Payload;->load\(\)V`},
		{ID: "url", Severity: "high", PatternType: PatRegex, Pattern: `https://control\.example/LEFT_PART`},
		{ID: "cross_class_false_positive", Severity: "high", PatternType: PatRegexAnd, Patterns: []string{"LEFT_PART", "RIGHT_PART"}},
	}}})
}

func TestDEXStreamingSASTMatchesEagerSource(t *testing.T) {
	data := dexStreamFixture(t, 6)
	for _, embedded := range []bool{false, true} {
		for _, duplicate := range []bool{false, true} {
			t.Run(fmt.Sprintf("embedded=%t/duplicate=%t", embedded, duplicate), func(t *testing.T) {
				engine := dexStreamEngine()
				if embedded {
					var err error
					engine, err = NewEngineFromEmbedded()
					if err != nil {
						t.Fatal(err)
					}
				}
				existing := map[string]bool{}
				if duplicate {
					existing["Lstream/Probe000;"] = true
				}
				want, wantScanned, wantClasses, wantErr := eagerDEXSAST(engine, "classes.dex", data, existing)
				got, scanned, classes, err := engine.scanInput("classes.dex", data, existing)
				if wantErr != nil || err != nil {
					t.Fatalf("eager=%v streaming=%v", wantErr, err)
				}
				if scanned != wantScanned || classes != wantClasses || classes != 6 || !reflect.DeepEqual(got, want) {
					t.Fatalf("streamed findings, order or coordinates differ: classes=%d/%d scanned=%t/%t\ngot=%#v\nwant=%#v", classes, wantClasses, scanned, wantScanned, got, want)
				}
				if !embedded {
					literalHits := 0
					for _, hit := range got {
						if hit.RuleID == "cross_class_false_positive" {
							t.Fatal("DEX string pool combined unrelated class bodies")
						}
						if hit.RuleID == "numeric_literal" {
							literalHits++
						}
					}
					wantHits := 6
					if duplicate {
						wantHits--
					}
					if literalHits != wantHits {
						t.Fatalf("validated padding instruction literals disappeared: got=%d want=%d", literalHits, wantHits)
					}
				}
			})
		}
	}
}

func TestDEXStreamingSASTPreservesParseErrorsAndCancellation(t *testing.T) {
	engine := dexStreamEngine()
	valid := dexStreamFixture(t, 2)
	for _, data := range [][]byte{nil, []byte("invalid DEX"), valid[:100]} {
		want, wantScanned, wantClasses, wantErr := eagerDEXSAST(engine, "classes.dex", data, nil)
		got, scanned, classes, err := engine.scanInput("classes.dex", data, nil)
		if wantErr == nil || err == nil || err.Error() != wantErr.Error() || !reflect.DeepEqual(got, want) || scanned != wantScanned || classes != wantClasses {
			t.Fatalf("malformed DEX result changed: eager=%v streaming=%v", wantErr, err)
		}
	}
	for _, stopErr := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(stopErr.Error(), func(t *testing.T) {
			ctx := context.Context(context.Background())
			if stopErr == context.Canceled {
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			} else {
				deadline, cancel := context.WithDeadline(ctx, time.Time{})
				defer cancel()
				ctx = deadline
			}
			matches, scanned, classes, err := engine.scanInputContext(ctx, "classes.dex", valid, nil)
			if !errors.Is(err, stopErr) || len(matches) != 0 || scanned || classes != 0 {
				t.Fatalf("stopped DEX was still scanned: matches=%d scanned=%t classes=%d error=%v", len(matches), scanned, classes, err)
			}
		})
	}
}

var sastDEXBenchmarkSink int

func BenchmarkSASTDEXSource(b *testing.B) {
	data := dexStreamFixture(b, 128)
	benchmarkSASTDEXSource(b, data)
}

func BenchmarkSASTDEXSourceRealAPK(b *testing.B) {
	path := os.Getenv("MEGA_BENCH_APK")
	if path == "" {
		b.Skip("MEGA_BENCH_APK not set")
	}
	z, err := zip.OpenReader(path)
	if err != nil {
		b.Fatal(err)
	}
	defer z.Close()
	for _, entry := range z.File {
		if !strings.HasSuffix(strings.ToLower(entry.Name), ".dex") {
			continue
		}
		if selected := os.Getenv("MEGA_BENCH_DEX"); selected != "" && selected != entry.Name {
			continue
		}
		if entry.UncompressedSize64 > 16<<20 {
			b.Fatalf("DEX exceeds production SAST budget: %s", entry.Name)
		}
		r, err := entry.Open()
		if err != nil {
			b.Fatal(err)
		}
		data, readErr := io.ReadAll(io.LimitReader(r, (16<<20)+1))
		r.Close()
		if readErr != nil || len(data) > 16<<20 {
			b.Fatalf("read DEX %s: %v", entry.Name, readErr)
		}
		b.Run(entry.Name, func(b *testing.B) { benchmarkSASTDEXSource(b, data) })
	}
}

func benchmarkSASTDEXSource(b *testing.B, data []byte) {
	b.Helper()
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		b.Fatal(err)
	}
	for _, streaming := range []bool{false, true} {
		name := "eager"
		if streaming {
			name = "stream"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				var matches []Match
				var classes int
				var err error
				if streaming {
					matches, _, classes, err = engine.scanInput("classes.dex", data, nil)
				} else {
					matches, _, classes, err = eagerDEXSAST(engine, "classes.dex", data, nil)
				}
				if err != nil {
					b.Fatal(err)
				}
				sastDEXBenchmarkSink = len(matches) + classes
				b.ReportMetric(float64(classes), "classes/op")
				b.ReportMetric(float64(len(matches)), "findings/op")
			}
		})
	}
}
