//go:build !windows

package pipeline

import "runtime/metrics"

// ProcessCPUSeconds estimates non-idle Go runtime CPU time, excluding native work.
func ProcessCPUSeconds() float64 {
	samples := []metrics.Sample{
		{Name: "/cpu/classes/total:cpu-seconds"},
		{Name: "/cpu/classes/idle:cpu-seconds"},
	}
	metrics.Read(samples)
	if samples[0].Value.Kind() != metrics.KindFloat64 || samples[1].Value.Kind() != metrics.KindFloat64 {
		return 0
	}
	return max(0, samples[0].Value.Float64()-samples[1].Value.Float64())
}
