//go:build darwin

package main

import (
	"strconv"
	"syscall"
)

// totalPhysicalMemory reports installed RAM; 0 when the host does not say.
func totalPhysicalMemory() uint64 {
	value, err := syscall.Sysctl("hw.memsize")
	if err != nil {
		return 0
	}
	total, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0
	}
	return total
}
