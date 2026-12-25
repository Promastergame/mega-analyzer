package main

// A packed app holds about 2 GB of live data at the peak of its scan. The Go
// default GC target (100%) lets the heap double on top of that before the
// next cycle; measured on a 4-core/10 GB host that was 3.7 GB of peak RSS,
// with the page file already in use. Halving the headroom cost about a tenth
// more CPU (twice the mark cycles) and brought the peak down to 2.8 GB. The
// trade only pays off where that memory is scarce: on a larger host the
// runtime default finishes sooner.
const (
	memoryFrugalHostBytes = 16 << 30
	memoryFrugalGCPercent = 50
)

// defaultGCPercent is the GC target percent for a run that set none: 0 keeps
// the runtime default. A totalRAM of 0 means the host did not report it.
func defaultGCPercent(totalRAM uint64) int {
	if totalRAM > 0 && totalRAM <= memoryFrugalHostBytes {
		return memoryFrugalGCPercent
	}
	return 0
}
