package pipeline

import "syscall"

// ProcessCPUSeconds returns cumulative kernel and user CPU time, excluding idle time.
func ProcessCPUSeconds() float64 {
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return 0
	}
	var start, end, kernel, user syscall.Filetime
	if syscall.GetProcessTimes(proc, &start, &end, &kernel, &user) != nil {
		return 0
	}
	// These FILETIMEs are durations in 100 ns units, not timestamps.
	k := uint64(kernel.HighDateTime)<<32 | uint64(kernel.LowDateTime)
	u := uint64(user.HighDateTime)<<32 | uint64(user.LowDateTime)
	return float64(k+u) / 1e7
}
