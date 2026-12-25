package apkloader

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/parser"
)

func compactPaddingTestParser() (*DEXParser, *ClassDef) {
	p, c := paddingTestClass()
	c.AccessFlags = 1
	c.SourceFile = "r8-map-id-" + strings.Repeat("a", 64)
	c.InstanceFields = []*EncodedField{{Name: "value", TypeName: "I", AccessFlags: 2}}
	p.fields[0] = &Field{ClassName: c.ClassName, FieldName: "value", TypeName: "I"}
	for i, m := range c.DirectMethods {
		m.ClassName = c.ClassName
		m.AccessFlags = 0x10001
		m.ReturnType = "V"
		m.Code.RegistersSize = uint16(i + 2)
	}
	for i, m := range c.VirtualMethods {
		m.ClassName = c.ClassName
		m.Name = "get" + strconv.Itoa(i)
		m.AccessFlags = 1
		m.ReturnType = "I"
		m.Code.RegistersSize = uint16(i + 2)
	}
	c.VirtualMethods[0].ReturnType = "Ljava/lang/String;"
	c.VirtualMethods[0].Code.Insns = []uint16{0x001a, 0, 0x0011}
	c.VirtualMethods[1].Code.Insns = []uint16{0x0052, 0, 0x000f}
	p.classes = []*ClassDef{c}
	return p, c
}

func TestCompactTrivialPaddingIRPreservesSignatures(t *testing.T) {
	for _, mode := range []string{"walk", "stream", "collect"} {
		t.Run(mode, func(t *testing.T) {
			p, c := compactPaddingTestParser()
			full := generateSmaliClassBytes(c, p)
			var got DEXClassIR
			opts := OwnedDEXOptions{EnableHyperion: true, CompactTrivialPaddingIR: true}
			var err error
			switch mode {
			case "walk":
				err = p.WalkClassOwnedProgress(context.Background(), opts, func(unit DEXClassIR) error { got = unit; return nil }, nil)
			case "stream":
				err = p.StreamOwnedBundle(context.Background(), opts, func(unit DEXClassIR, _ *OwnedEnvironment) error { got = unit; return nil }, nil)
			case "collect":
				var bundle *OwnedDEXBundle
				bundle, err = p.CollectOwnedBundle(context.Background(), opts, nil)
				if err == nil && len(bundle.Classes) == 1 {
					got = bundle.Classes[0]
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if !got.TrivialPadding || got.ClassName != c.ClassName || len(got.Methods) != 0 {
				t.Fatalf("padding ownership changed: class=%q padding=%v methods=%d", got.ClassName, got.TrivialPadding, len(got.Methods))
			}
			if len(got.IR) >= len(full) || bytes.Contains(got.IR, []byte("const-string")) {
				t.Fatal("compact padding still formatted instruction bodies")
			}
			if bytes.Count(got.IR, []byte{'\n'}) != bytes.Count(full, []byte{'\n'}) {
				t.Fatal("compact padding changed source line positions")
			}
			wantClass, err := parser.NewSmaliParser(string(full)).ParseSignatures()
			if err != nil {
				t.Fatal(err)
			}
			gotClass, err := parser.NewSmaliParser(string(got.IR)).ParseSignatures()
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(gotClass, wantClass) {
				t.Fatalf("signature inventory changed:\nfull=%#v\ncompact=%#v", wantClass, gotClass)
			}
		})
	}
}

func TestCompactTrivialPaddingIRRequiresOptInAndCompleteValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		compact bool
		mutate  func(*DEXParser, *ClassDef)
	}{
		{name: "default full padding"},
		{name: "URL string", compact: true, mutate: func(_ *DEXParser, c *ClassDef) { c.VirtualMethods[0].Code.Insns[1] = 1 }},
		{name: "external call", compact: true, mutate: func(_ *DEXParser, c *ClassDef) { c.VirtualMethods[0].Code.Insns = []uint16{0x1070, 1, 0, 0x000e} }},
		{name: "annotation", compact: true, mutate: func(_ *DEXParser, c *ClassDef) { c.Annotations = []DEXAnnotation{{}} }},
		{name: "source URL", compact: true, mutate: func(_ *DEXParser, c *ClassDef) { c.SourceFile = "https://c2.example/hidden" }},
		{name: "truncated instruction", compact: true, mutate: func(_ *DEXParser, c *ClassDef) { c.VirtualMethods[0].Code.Insns = []uint16{0x0018, 0x000e} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, c := compactPaddingTestParser()
			if tc.mutate != nil {
				tc.mutate(p, c)
			}
			want := generateSmaliClassBytes(c, p)
			var got DEXClassIR
			if err := p.WalkClassOwnedProgress(context.Background(), OwnedDEXOptions{CompactTrivialPaddingIR: tc.compact}, func(unit DEXClassIR) error { got = unit; return nil }, nil); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.IR, want) {
				t.Fatal("full instruction text changed without validated padding opt-in")
			}
		})
	}
}

func TestCompactTrivialPaddingIRPreservesUnusualMetadataLines(t *testing.T) {
	p, c := compactPaddingTestParser()
	p.fields[0].FieldName = "value\nextra"
	p.methods[0].ReturnType = "V\nextra"
	full := generateSmaliClassBytes(c, p)
	if !p.IsTrivialDEXPadding(c) {
		t.Fatal("fixture is not padding")
	}
	compact := p.classAnalysisIR(c, true, OwnedDEXOptions{CompactTrivialPaddingIR: true})
	want, err := parser.NewSmaliParser(string(full)).ParseSignatures()
	if err != nil {
		t.Fatal(err)
	}
	got, err := parser.NewSmaliParser(string(compact)).ParseSignatures()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("unusual metadata shifted source line ranges")
	}
}

var paddingIRBenchmarkSink int

func BenchmarkValidatedPaddingIR(b *testing.B) {
	for _, compact := range []bool{false, true} {
		name := "full"
		if compact {
			name = "compact"
		}
		b.Run(name, func(b *testing.B) {
			p, c := compactPaddingTestParser()
			p.classes = make([]*ClassDef, 256)
			for i := range p.classes {
				p.classes[i] = c
			}
			benchmarkPaddingIRWalk(b, p, nil, compact)
		})
	}
}

// Set MEGA_BENCH_APK to a real APK to measure the same class stream and
// signature-only padding consumer as production, including a fresh lazy DEX
// parse on each iteration. Setup/decompression stays outside the measured loop.
func BenchmarkValidatedPaddingIRRealAPK(b *testing.B) {
	path := os.Getenv("MEGA_BENCH_APK")
	if path == "" {
		b.Skip("MEGA_BENCH_APK not set")
	}
	z, err := zip.OpenReader(path)
	if err != nil {
		b.Fatal(err)
	}
	defer z.Close()
	for _, file := range z.File {
		if !strings.HasSuffix(strings.ToLower(file.Name), ".dex") {
			continue
		}
		if selected := os.Getenv("MEGA_BENCH_DEX"); selected != "" && selected != file.Name {
			continue
		}
		if file.UncompressedSize64 > 64<<20 {
			b.Fatalf("DEX exceeds 64 MiB benchmark setup budget: %s", file.Name)
		}
		r, err := file.Open()
		if err != nil {
			b.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(r, (64<<20)+1))
		r.Close()
		if err != nil || len(data) > 64<<20 {
			b.Fatalf("read DEX %s: %v", file.Name, err)
		}
		for _, compact := range []bool{false, true} {
			name := file.Name + "/full"
			if compact {
				name = file.Name + "/compact"
			}
			b.Run(name, func(b *testing.B) { benchmarkPaddingIRWalk(b, nil, data, compact) })
		}
	}
}

func benchmarkPaddingIRWalk(b *testing.B, fixture *DEXParser, data []byte, compact bool) {
	b.Helper()
	ctx := context.Background()
	opts := OwnedDEXOptions{CompactTrivialPaddingIR: compact}
	totalBytes, paddingCount, classCount := 0, 0, 0
	if len(data) != 0 {
		b.SetBytes(int64(len(data)))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p := fixture
		if p == nil {
			var err error
			p, err = ParseDEXLazy(ctx, data)
			if err != nil {
				b.Fatal(err)
			}
		}
		err := p.WalkClassOwnedProgress(ctx, opts, func(unit DEXClassIR) error {
			totalBytes += len(unit.IR)
			classCount++
			if unit.TrivialPadding {
				paddingCount++
				class, err := parser.NewSmaliParser(string(unit.IR)).ParseSignatures()
				if err != nil {
					return err
				}
				paddingIRBenchmarkSink = len(class.Methods)
			}
			return nil
		}, nil)
		if fixture == nil {
			p.Close()
		}
		if err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	paddingIRBenchmarkSink = totalBytes
	b.ReportMetric(float64(totalBytes)/float64(b.N), "IR-bytes/op")
	b.ReportMetric(float64(paddingCount)/float64(b.N), "padding-classes/op")
	b.ReportMetric(float64(classCount)/float64(b.N), "classes/op")
}
