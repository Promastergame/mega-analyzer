//go:build linux

package main

import (
	"os"
	"strconv"
	"strings"
)

// totalPhysicalMemory reports installed RAM; 0 when the host does not say.
func totalPhysicalMemory() uint64 {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			if kilobytes, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				return kilobytes << 10
			}
		}
		break
	}
	return 0
}
