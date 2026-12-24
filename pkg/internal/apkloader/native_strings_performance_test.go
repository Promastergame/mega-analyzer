package apkloader

import (
	"bytes"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// Preserve the previous copying scanner as an independent parity oracle and
// benchmark baseline. In particular, minLen <= 0 historically emits empty runs.
func legacyNativeStringOccurrences(data []byte, minLen int) []strOcc {
	var out []strOcc
	var cur []byte
	start := 0
	for i, b := range data {
		if b >= 0x20 && b < 0x7f {
			if len(cur) == 0 {
				start = i
			}
			cur = append(cur, b)
			continue
		}
		if len(cur) >= minLen {
			out = append(out, strOcc{val: string(cur), offset: start})
		}
		cur = cur[:0]
	}
	if len(cur) >= minLen {
		out = append(out, strOcc{val: string(cur), offset: start})
	}
	return out
}

func TestNativeStringRangesLegacyParity(t *testing.T) {
	inputs := [][]byte{
		nil,
		{},
		{0, 0, 0xff},
		[]byte("abcde"),
		[]byte("\x00abcd\x00abcde\x7fabcdef\xfftail-without-terminator"),
		bytes.Repeat([]byte("long run "), 2000),
	}
	rng := rand.New(rand.NewSource(927))
	for i := 0; i < 128; i++ {
		data := make([]byte, rng.Intn(2048))
		for j := range data {
			data[j] = byte(rng.Intn(256))
		}
		inputs = append(inputs, data)
	}
	for i, data := range inputs {
		for _, minLen := range []int{-1, 0, 1, 4, 5, 8, 512} {
			want := legacyNativeStringOccurrences(data, minLen)
			got := extractStringOccurrences(data, minLen)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("input=%d minLen=%d: got=%#v want=%#v", i, minLen, got, want)
			}
			stringsGot := extractStrings(data, minLen)
			if len(stringsGot) != len(want) {
				t.Fatalf("input=%d minLen=%d: strings=%d occurrences=%d", i, minLen, len(stringsGot), len(want))
			}
			for j := range want {
				if stringsGot[j] != want[j].val {
					t.Fatalf("input=%d minLen=%d string=%d differs", i, minLen, j)
				}
			}
		}
	}
}

func TestNativeStringRangesBorrowAndEarlyStop(t *testing.T) {
	data := []byte("\x00first\x00second\x00third")
	calls := 0
	for offset, raw := range nativeStringRanges(data, 5) {
		calls++
		if offset != 1 || string(raw) != "first" || &raw[0] != &data[offset] {
			t.Fatalf("range was copied or mislocated: offset=%d bytes=%q", offset, raw)
		}
		break
	}
	if calls != 1 {
		t.Fatalf("iterator did not stop: %d callbacks", calls)
	}
}

func TestNativeStringDataPreservesFindings(t *testing.T) {
	data := []byte(strings.Join([]string{
		"Ptrace", "runtime.main", "package.example.checkPtrace",
		"frida gadget loaded", "libfrida", "/system/bin/su", "getprop ro.debuggable",
		"http://example.com", "http://control.example.net/path", "xposed module",
		"frida gadget loaded", strings.Repeat("ordinary ", 1024),
		"a1234567890abcdef.onion", "last string /system/bin/sh",
	}, "\x00"))
	for _, goBinary := range []bool{false, true} {
		var values []string
		for _, occurrence := range legacyNativeStringOccurrences(data, 5) {
			value := occurrence.val
			if !goBinary || value != "Ptrace" && !nativeGoSymbolName(value) {
				values = append(values, value)
			}
		}
		want, got := &NativeScanReport{}, &NativeScanReport{}
		scanNativeStrings(want, values)
		scanNativeStringData(got, data, goBinary)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("goBinary=%t: streamed findings differ:\ngot=%#v\nwant=%#v", goBinary, got.Findings, want.Findings)
		}
	}
}

var nativeStringScanBenchmarkSink int

func nativeStringBenchmarkData() []byte {
	// Short metadata strings, rejected numeric candidates and long printable
	// tables approximate the mixture found in bundled native libraries.
	data := bytes.Repeat([]byte("\x00package.example.Function\x00ordinary native text\x00123456\x00"), 16384)
	data = append(data, bytes.Repeat([]byte("ordinary literal "), 16384)...)
	return append(data, []byte("\x00frida gadget loaded\x00http://control.example.net/path\x00/system/bin/su")...)
}

func BenchmarkNativeStringInventory(b *testing.B) {
	data := nativeStringBenchmarkData()
	b.Run("legacy", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(data)))
		for b.Loop() {
			count := 0
			for _, occurrence := range legacyNativeStringOccurrences(data, 5) {
				count += len(occurrence.val)
			}
			nativeStringScanBenchmarkSink = count
		}
	})
	b.Run("stream", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(data)))
		for b.Loop() {
			count := 0
			for _, raw := range nativeStringRanges(data, 5) {
				count += len(raw)
			}
			nativeStringScanBenchmarkSink = count
		}
	})
}

func BenchmarkNativeStringRules(b *testing.B) {
	data := nativeStringBenchmarkData()
	b.Run("legacy", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(data)))
		for b.Loop() {
			occurrences := legacyNativeStringOccurrences(data, 5)
			values := make([]string, len(occurrences))
			for i, occurrence := range occurrences {
				values[i] = occurrence.val
			}
			report := &NativeScanReport{}
			scanNativeStrings(report, values)
			nativeStringScanBenchmarkSink = len(report.Findings)
		}
	})
	b.Run("stream", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(data)))
		for b.Loop() {
			report := &NativeScanReport{}
			scanNativeStringData(report, data, false)
			nativeStringScanBenchmarkSink = len(report.Findings)
		}
	})
}
