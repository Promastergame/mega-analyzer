package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strconv"
	"sync"
	"time"

	"mega-analyzer/pkg/internal/pipeline"
)

const perfSampleInterval = time.Second

type perfSnapshot struct {
	At             time.Time `json:"at"`
	CPUSecs        float64   `json:"cpu_seconds"`
	RSSBytes       int64     `json:"process_rss_bytes,omitempty"`
	HeapAllocBytes uint64    `json:"heap_alloc_bytes"`
	HeapInuseBytes uint64    `json:"heap_inuse_bytes"`
	HeapSysBytes   uint64    `json:"heap_sys_bytes"`
	TotalAlloc     uint64    `json:"total_alloc_bytes"`
	NumGC          uint32    `json:"gc_cycles"`
	Goroutines     int       `json:"goroutines"`
}

type perfStage struct {
	Name           string        `json:"name"`
	Source         string        `json:"source"`
	StartedAt      time.Time     `json:"started_at,omitempty"`
	Duration       time.Duration `json:"duration_ns"`
	CPUSecs        float64       `json:"cpu_seconds,omitempty"`
	HeapBefore     uint64        `json:"heap_before_bytes,omitempty"`
	HeapAfter      uint64        `json:"heap_after_bytes,omitempty"`
	HeapAllocated  uint64        `json:"heap_allocated_bytes,omitempty"`
	RSSBefore      int64         `json:"rss_before_bytes,omitempty"`
	RSSAfter       int64         `json:"rss_after_bytes,omitempty"`
	GoroutinesDiff int           `json:"goroutines_diff,omitempty"`
	GCCycles       uint32        `json:"gc_cycles,omitempty"`
	Failed         bool          `json:"failed,omitempty"`
}

type perfDocument struct {
	StartedAt time.Time    `json:"started_at"`
	Finished  time.Time    `json:"finished_at"`
	Stages    []perfStage  `json:"stages"`
	Samples   int          `json:"resource_samples"`
	Final     perfSnapshot `json:"final_resources"`
	Notes     []string     `json:"notes,omitempty"`
}

type perfDiagnostics struct {
	started  time.Time
	mu       sync.Mutex
	stages   []perfStage
	samples  []perfSnapshot
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once
}

func newPerfDiagnostics() *perfDiagnostics {
	d := &perfDiagnostics{
		started: time.Now(),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
		stages:  make([]perfStage, 0, 16),
		samples: make([]perfSnapshot, 0, 120),
	}
	d.appendSample(readPerfSnapshot())
	go d.sampleLoop()
	return d
}

func readPerfSnapshot() perfSnapshot {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	cpu := metrics.Sample{Name: "/cpu/classes/total:cpu-seconds"}
	cpuSamples := []metrics.Sample{cpu}
	metrics.Read(cpuSamples)
	cpuSeconds := 0.0
	if cpuSamples[0].Value.Kind() == metrics.KindFloat64 {
		cpuSeconds = cpuSamples[0].Value.Float64()
	}
	return perfSnapshot{
		At:             time.Now(),
		CPUSecs:        cpuSeconds,
		RSSBytes:       processRSSBytes(),
		HeapAllocBytes: mem.HeapAlloc,
		HeapInuseBytes: mem.HeapInuse,
		HeapSysBytes:   mem.HeapSys,
		TotalAlloc:     mem.TotalAlloc,
		NumGC:          mem.NumGC,
		Goroutines:     runtime.NumGoroutine(),
	}
}

func (d *perfDiagnostics) sampleLoop() {
	defer close(d.done)
	ticker := time.NewTicker(perfSampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			d.appendSample(readPerfSnapshot())
		case <-d.stop:
			d.appendSample(readPerfSnapshot())
			return
		}
	}
}

func (d *perfDiagnostics) appendSample(s perfSnapshot) {
	d.mu.Lock()
	d.samples = append(d.samples, s)
	d.mu.Unlock()
}

func (d *perfDiagnostics) beginStage(name string) func(error) {
	if d == nil {
		return func(error) {}
	}
	start := readPerfSnapshot()
	ended := false
	return func(err error) {
		if ended {
			return
		}
		ended = true
		end := readPerfSnapshot()
		stage := perfStage{
			Name:           name,
			Source:         "run",
			StartedAt:      start.At,
			Duration:       end.At.Sub(start.At),
			CPUSecs:        max(0, end.CPUSecs-start.CPUSecs),
			HeapBefore:     start.HeapAllocBytes,
			HeapAfter:      end.HeapAllocBytes,
			HeapAllocated:  end.TotalAlloc - start.TotalAlloc,
			RSSBefore:      start.RSSBytes,
			RSSAfter:       end.RSSBytes,
			GoroutinesDiff: end.Goroutines - start.Goroutines,
			GCCycles:       end.NumGC - start.NumGC,
			Failed:         err != nil,
		}
		d.mu.Lock()
		d.stages = append(d.stages, stage)
		d.mu.Unlock()
	}
}

func (d *perfDiagnostics) addPipelineStages(timings []pipeline.StageTiming, traces []pipeline.StageMetrics) {
	if d == nil {
		return
	}
	rows := make([]perfStage, 0, len(timings)+len(traces))
	for _, timing := range timings {
		rows = append(rows, perfStage{
			Name: timing.Name, Source: timing.Source, StartedAt: timing.StartedAt, Duration: timing.Duration,
			CPUSecs: timing.CPUSeconds, HeapBefore: timing.HeapBefore, HeapAfter: timing.HeapAfter,
			HeapAllocated: timing.HeapAllocated, GoroutinesDiff: timing.GoroutinesDelta, GCCycles: timing.GCCycles,
		})
	}
	for _, trace := range traces {
		rows = append(rows, perfStage{
			Name:      trace.Name,
			Source:    "pipeline-trace",
			StartedAt: trace.StartTime,
			Duration:  trace.Duration,
			HeapAfter: uint64(max(int64(0), trace.Memory)),
		})
	}
	d.mu.Lock()
	d.stages = append(d.stages, rows...)
	d.mu.Unlock()
}

func (d *perfDiagnostics) stopAndWrite(dir string) error {
	if d == nil {
		return nil
	}
	d.stopOnce.Do(func() { close(d.stop) })
	<-d.done
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create diagnostics directory: %w", err)
	}
	d.mu.Lock()
	samples := append([]perfSnapshot(nil), d.samples...)
	stages := append([]perfStage(nil), d.stages...)
	d.mu.Unlock()
	final := readPerfSnapshot()
	doc := perfDocument{
		StartedAt: d.started,
		Finished:  final.At,
		Stages:    stages,
		Samples:   len(samples),
		Final:     final,
		Notes: []string{
			"CPU seconds are Go runtime process CPU time; they can exceed wall time when multiple cores are busy.",
			"Heap allocation snapshots describe Go-managed memory. RSS is the Windows process working set when available.",
			"Compare repeated runs and heap profiles to distinguish retained memory from temporary allocations.",
		},
	}
	if err := writeJSONFile(filepath.Join(dir, "performance.json"), doc); err != nil {
		return fmt.Errorf("write performance summary: %w", err)
	}
	if err := writeResourceCSV(filepath.Join(dir, "resources.csv"), samples); err != nil {
		return fmt.Errorf("write resource samples: %w", err)
	}
	if err := writeStageCSV(filepath.Join(dir, "stages.csv"), stages); err != nil {
		return fmt.Errorf("write stage timings: %w", err)
	}
	return nil
}

func writeJSONFile(path string, value any) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	writeErr := enc.Encode(value)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func writeResourceCSV(path string, samples []perfSnapshot) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"elapsed_seconds", "timestamp", "cpu_seconds", "process_rss_bytes", "heap_alloc_bytes", "heap_inuse_bytes", "heap_sys_bytes", "total_alloc_bytes", "gc_cycles", "goroutines"})
	started := time.Time{}
	if len(samples) != 0 {
		started = samples[0].At
	}
	for _, s := range samples {
		_ = w.Write([]string{
			strconv.FormatFloat(s.At.Sub(started).Seconds(), 'f', 3, 64), s.At.Format(time.RFC3339Nano),
			strconv.FormatFloat(s.CPUSecs, 'f', 3, 64), strconv.FormatInt(s.RSSBytes, 10),
			strconv.FormatUint(s.HeapAllocBytes, 10), strconv.FormatUint(s.HeapInuseBytes, 10), strconv.FormatUint(s.HeapSysBytes, 10),
			strconv.FormatUint(s.TotalAlloc, 10), strconv.FormatUint(uint64(s.NumGC), 10), strconv.Itoa(s.Goroutines),
		})
	}
	w.Flush()
	writeErr := w.Error()
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func writeStageCSV(path string, stages []perfStage) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"source", "stage", "started_at", "duration_ms", "cpu_seconds", "heap_before_bytes", "heap_after_bytes", "heap_allocated_bytes", "rss_before_bytes", "rss_after_bytes", "goroutine_delta", "gc_cycles", "failed"})
	for _, s := range stages {
		_ = w.Write([]string{
			s.Source, s.Name, s.StartedAt.Format(time.RFC3339Nano), strconv.FormatFloat(float64(s.Duration)/float64(time.Millisecond), 'f', 3, 64),
			strconv.FormatFloat(s.CPUSecs, 'f', 3, 64), strconv.FormatUint(s.HeapBefore, 10), strconv.FormatUint(s.HeapAfter, 10), strconv.FormatUint(s.HeapAllocated, 10),
			strconv.FormatInt(s.RSSBefore, 10), strconv.FormatInt(s.RSSAfter, 10), strconv.Itoa(s.GoroutinesDiff), strconv.FormatUint(uint64(s.GCCycles), 10), strconv.FormatBool(s.Failed),
		})
	}
	w.Flush()
	writeErr := w.Error()
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}
