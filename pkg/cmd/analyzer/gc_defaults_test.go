package main

import "testing"

func TestDefaultGCPercentFollowsHostMemory(t *testing.T) {
	cases := []struct {
		name string
		ram  uint64
		want int
	}{
		{"host did not report", 0, 0},
		{"small host", 8 << 30, memoryFrugalGCPercent},
		{"at the threshold", 16 << 30, memoryFrugalGCPercent},
		{"larger host", 17 << 30, 0},
		{"workstation", 64 << 30, 0},
	}
	for _, tc := range cases {
		if got := defaultGCPercent(tc.ram); got != tc.want {
			t.Errorf("%s: defaultGCPercent(%d) = %d, want %d", tc.name, tc.ram, got, tc.want)
		}
	}
}

// On a host that reports its memory the policy has to make a decision, so
// the platform probe itself is exercised.
func TestTotalPhysicalMemoryIsPlausible(t *testing.T) {
	if total := totalPhysicalMemory(); total != 0 && total < 128<<20 {
		t.Fatalf("installed RAM reported as %d bytes", total)
	}
	if percent := defaultGCPercent(totalPhysicalMemory()); percent != 0 && percent != memoryFrugalGCPercent {
		t.Fatalf("default GC percent %d is neither the runtime default nor the frugal one", percent)
	}
}
