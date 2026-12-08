//go:build !windows && !linux && !darwin

package main

// totalPhysicalMemory is unknown on this platform: the analyzer keeps the
// runtime's GC default instead of guessing the host's size.
func totalPhysicalMemory() uint64 {
	return 0
}
