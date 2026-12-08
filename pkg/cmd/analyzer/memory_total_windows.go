//go:build windows

package main

import "unsafe"

// totalPhysicalMemory reports installed RAM; 0 when the host does not say.
func totalPhysicalMemory() uint64 {
	var mem memoryStatusEx
	mem.length = uint32(unsafe.Sizeof(mem))
	if ok, _, _ := procGlobalMemory.Call(uintptr(unsafe.Pointer(&mem))); ok == 0 {
		return 0
	}
	return mem.totalPhys
}
