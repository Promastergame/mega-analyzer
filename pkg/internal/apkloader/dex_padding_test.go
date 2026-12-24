package apkloader

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"testing"
)

func paddingTestClass() (*DEXParser, *ClassDef) {
	const name = "Ltest/ConstantFamily;"
	p := &DEXParser{strings: []string{"123", "https://example.org/real-endpoint"},
		methods: []*Method{{ClassName: "Ljava/lang/Object;", MethodName: "<init>"}, {ClassName: "Ljava/lang/Runtime;", MethodName: "exec"}},
		fields:  []*Field{{ClassName: name}, {ClassName: "Ltest/Other;"}}}
	c := &ClassDef{ClassName: name, SuperClass: "Ljava/lang/Object;",
		DirectMethods: []*EncodedMethod{{Name: "<init>", Code: &CodeItem{Insns: []uint16{0x1070, 0, 0, 0x000e}}}}}
	for i := 0; i < 8; i++ {
		c.VirtualMethods = append(c.VirtualMethods, &EncodedMethod{Name: "getter", Code: &CodeItem{Insns: []uint16{0x1012, 0x000f}}})
	}
	return p, c
}

func TestTrivialDEXPaddingRequiresCompleteBenignBodies(t *testing.T) {
	p, c := paddingTestClass()
	if !p.IsTrivialDEXPadding(c) {
		t.Fatal("constant/getter family was not recognized")
	}
	for _, tc := range []struct {
		name string
		code []uint16
		want bool
	}{
		{"numeric string", []uint16{0x001a, 0, 0x0011}, true},
		{"own field", []uint16{0x0052, 0, 0x000f}, true},
		{"URL string", []uint16{0x001a, 1, 0x0011}, false},
		{"foreign field", []uint16{0x0052, 1, 0x000f}, false},
		{"own field write outside constructor", []uint16{0x0059, 0, 0x000e}, false},
		{"external invoke", []uint16{0x1070, 1, 0, 0x000e}, false},
		{"branch", []uint16{0x0128, 0x000e}, false},
		{"truncated wide constant", []uint16{0x0018, 0x000e}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, c := paddingTestClass()
			c.VirtualMethods[0].Code.Insns = tc.code
			if got := p.IsTrivialDEXPadding(c); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	c.Annotations = []DEXAnnotation{{}}
	if p.IsTrivialDEXPadding(c) {
		t.Fatal("annotation contents were skipped without inspection")
	}
	p, c = paddingTestClass()
	c.SourceFile = "https://c2.example/gate"
	if p.IsTrivialDEXPadding(c) {
		t.Fatal("source metadata URL would bypass network detectors")
	}
}

func TestLocalSampleTrivialPaddingIsMeasuredFromInstructions(t *testing.T) {
	const sample = "../../../viruses/ecdd92123fbe0f566c88b94965e26203c9fd99ef62c9316beede94f212cd0c25.apk"
	if _, err := os.Stat(sample); err != nil {
		t.Skip("local APK fixture is unavailable")
	}
	z, err := zip.OpenReader(sample)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	total := 0
	for _, f := range z.File {
		if len(f.Name) < 4 || f.Name[len(f.Name)-4:] != ".dex" {
			continue
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParseDEXLazy(context.Background(), data)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, c := range p.GetClasses() {
			if p.IsTrivialDEXPadding(c) {
				count++
			}
			p.releaseClassCode(c)
		}
		p.Close()
		t.Logf("%s: %d validated classes", f.Name, count)
		total += count
	}
	if total != 21531 {
		t.Fatalf("validated class count changed: got %d, want 21531", total)
	}
}
