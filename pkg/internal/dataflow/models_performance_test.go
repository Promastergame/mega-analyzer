package dataflow

import (
	"strings"
	"testing"
)

func TestMethodMatchesBoundaries(t *testing.T) {
	for _, prefix := range []string{"", "Lx;->read", "Lcom/example/LongClassNameForAllocationCheck;->readValue", "Lпример;->читать", "x("} {
		for _, signature := range []string{"", prefix, prefix + "()V", prefix + "Extra()V", prefix + "(", "other" + prefix, "Lx;->reader()V"} {
			want := signature == prefix || strings.HasPrefix(signature, prefix+"(")
			if got := methodMatches(prefix, signature); got != want {
				t.Errorf("methodMatches(%q, %q) = %v, want %v", prefix, signature, got, want)
			}
		}
	}
}

var methodMatchesResult bool

func TestMethodMatchesNoAllocations(t *testing.T) {
	prefix := strings.Repeat("a", 128)
	signature := prefix + "()V"
	if allocs := testing.AllocsPerRun(1000, func() {
		methodMatchesResult = methodMatches(prefix, signature)
	}); allocs != 0 {
		t.Fatalf("methodMatches allocated %g times per call", allocs)
	}
}

func FuzzMethodMatchesEquivalent(f *testing.F) {
	f.Add("Landroid/content/Intent;->getStringExtra", "Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;")
	f.Add("", "(")
	f.Fuzz(func(t *testing.T, prefix, signature string) {
		want := signature == prefix || strings.HasPrefix(signature, prefix+"(")
		if methodMatches(prefix, signature) != want {
			t.Fatal("method signature boundary changed")
		}
	})
}

func BenchmarkMethodMatches(b *testing.B) {
	prefix := "Landroid/content/Intent;->getStringExtra"
	signature := prefix + "(Ljava/lang/String;)Ljava/lang/String;"
	b.ReportAllocs()
	for b.Loop() {
		methodMatchesResult = methodMatches(prefix, signature)
	}
}
