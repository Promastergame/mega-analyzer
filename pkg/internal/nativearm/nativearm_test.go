package nativearm

import (
	"encoding/binary"
	"testing"
)

func words(values ...uint32) []byte {
	b := make([]byte, 4*len(values))
	for i, value := range values {
		binary.LittleEndian.PutUint32(b[i*4:], value)
	}
	return b
}

func halfwords(values ...uint16) []byte {
	b := make([]byte, 2*len(values))
	for i, value := range values {
		binary.LittleEndian.PutUint16(b[i*2:], value)
	}
	return b
}

func armBL(site, target uint32) uint32 {
	return 0xeb000000 | (uint32(int32(target)-int32(site+8))>>2)&0xffffff
}

func a64BL(site, target uint32) uint32 {
	return 0x94000000 | (uint32(int32(target)-int32(site))>>2)&0x3ffffff
}

func resolveSyscall(uint64) string { return "syscall" }

func assertSyscall(t *testing.T, r Result, number uint64, abi string, fromCall bool) Syscall {
	t.Helper()
	if len(r.Syscalls) != 1 || r.Syscalls[0].Number != number || r.Syscalls[0].ABI != abi || r.Syscalls[0].FromCall != fromCall {
		t.Fatalf("wrong recovered syscall: %+v (coverage %+v)", r.Syscalls, r.Coverage)
	}
	return r.Syscalls[0]
}

func TestARMAndThumbEABISvc(t *testing.T) {
	t.Run("ARM MOVW and SVC", func(t *testing.T) {
		r := Analyze(words(0xe3007181, 0xef000000), 0x1000, ARM, nil)
		assertSyscall(t, r, 385, "arm-eabi", false)
		if r.Coverage.Decoded != 2 || r.Coverage.Unknown != 0 || r.Coverage.Bytes != 8 {
			t.Fatalf("wrong coverage: %+v", r.Coverage)
		}
	})
	t.Run("ARM copy and add", func(t *testing.T) {
		r := Analyze(words(0xe3004180, 0xe1a07004, 0xe2877001, 0xef000000), 0x1000, ARM, nil)
		assertSyscall(t, r, 385, "arm-eabi", false)
	})
	t.Run("Thumb add", func(t *testing.T) {
		r := Analyze(halfwords(0x27ff, 0x3782, 0xdf00), 0x1000, Thumb, nil)
		assertSyscall(t, r, 385, "arm-eabi", false)
	})
	t.Run("Thumb MOVW and SVC", func(t *testing.T) {
		r := Analyze(halfwords(0xf240, 0x1781, 0xdf00), 0x1000, Thumb, nil)
		assertSyscall(t, r, 385, "arm-eabi", false)
	})
}

func TestNamedSyscallArgumentsAndThumbBLXAlignment(t *testing.T) {
	arm := Analyze(words(0xe3000181, 0xe3a01001, armBL(0x1008, 0x2000)), 0x1000, ARM, resolveSyscall)
	s := assertSyscall(t, arm, 385, "arm-eabi", true)
	if len(s.Args) != 3 || !s.Args[0].Known || s.Args[0].Value != 1 || s.Args[1].Known {
		t.Fatalf("wrapper number was not removed or unknown argument invented: %+v", s.Args)
	}
	// Real instruction forms, with a call at address 2 mod 4. BLX aligns PC
	// before applying its signed displacement; BL uses the unaligned Thumb PC.
	thumb := Analyze(halfwords(0xf240, 0x1081, 0x4479, 0xf7ff, 0xef02), 0x92c, Thumb, func(target uint64) string {
		if target != 0x738 {
			t.Errorf("BLX target = %#x, want 0x738", target)
		}
		return "syscall@@GLIBC_2.4"
	})
	assertSyscall(t, thumb, 385, "arm-eabi", true)
	if len(thumb.Calls) != 1 || thumb.Calls[0].Address != 0x932 || !thumb.Calls[0].TargetKnown {
		t.Fatalf("callsite identity lost: %+v", thumb.Calls)
	}
}

func TestCallResolverPreservesDestinationISA(t *testing.T) {
	resolver := func(pointer uint64) string {
		if pointer == 0x738 || pointer == 0x2000 {
			return "syscall" // symbols point to ARM code, never same-address Thumb
		}
		return ""
	}
	for _, tc := range []struct {
		name string
		mode Mode
		base uint64
		code []byte
	}{
		{"Thumb BL to same ARM address", Thumb, 0x92c, halfwords(0xf240, 0x1081, 0x4479, 0xf7ff, 0xff01)},
		{"ARM BLX immediate switches Thumb", ARM, 0x1000, words(0xe3000181, 0xfa0003fd)},
		{"ARM BLX register Thumb bit", ARM, 0x1000, words(0xe3000181, 0xe3024001, 0xe12fff34)},
		{"Thumb BLX register Thumb bit", Thumb, 0x1000, halfwords(0xf240, 0x1081, 0xf242, 0x0401, 0x47a0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Analyze(tc.code, tc.base, tc.mode, resolver)
			if len(r.Syscalls) != 0 || len(r.Calls) != 1 || r.Calls[0].TargetMode != Thumb || r.Calls[0].Name != "" {
				t.Fatalf("ISA change was lost: %+v", r)
			}
		})
	}
	positive := Analyze(words(0xe3000181, 0xe3024000, 0xe12fff34), 0x1000, ARM, resolver)
	assertSyscall(t, positive, 385, "arm-eabi", true)
}

func TestMOVTHighHalfNeedsKnownLowHalf(t *testing.T) {
	arm := Analyze(words(0xe3000181, 0xe3400001, armBL(0x1008, 0x2000)), 0x1000, ARM, resolveSyscall)
	assertSyscall(t, arm, 0x10181, "arm-eabi", true)
	thumb := Analyze(halfwords(0xf240, 0x1081, 0xf2c0, 0x0001, 0xf000, 0xe87a), 0x1000, Thumb, resolveSyscall)
	assertSyscall(t, thumb, 0x10181, "arm-eabi", true)
	unknown := Analyze(words(0xe3400001, armBL(0x1004, 0x2000)), 0x1000, ARM, resolveSyscall)
	if len(unknown.Syscalls) != 0 {
		t.Fatalf("MOVT invented unknown low half: %+v", unknown.Syscalls)
	}
}

func TestAArch64SvcAndWrapper(t *testing.T) {
	movz := func(reg, number uint32) uint32 { return 0xd2800000 | number<<5 | reg }
	t.Run("SVC x8", func(t *testing.T) {
		r := Analyze(words(movz(8, 279), movz(0, 7), 0xd4000001), 0x1000, AArch64, nil)
		s := assertSyscall(t, r, 279, "aarch64-linux", false)
		if !s.Args[0].Known || s.Args[0].Value != 7 {
			t.Fatalf("svc x0 argument missing: %+v", s.Args)
		}
	})
	t.Run("wrapper copy add subtract", func(t *testing.T) {
		r := Analyze(words(movz(4, 280), 0xaa0403e0, 0xd1000400, movz(1, 5), a64BL(0x1010, 0x2000)), 0x1000, AArch64, resolveSyscall)
		s := assertSyscall(t, r, 279, "aarch64-linux", true)
		if !s.Args[0].Known || s.Args[0].Value != 5 {
			t.Fatalf("wrapper argument shift incorrect: %+v", s.Args)
		}
	})
	t.Run("W write zeroextends MOVK", func(t *testing.T) {
		// MOVZ x1,#0xffff,LSL#48; MOVK x1,#279; MOV w0,w1.
		r := Analyze(words(0xd2ffffe1, 0xf28022e1, 0x2a0103e0, a64BL(0x100c, 0x2000)), 0x1000, AArch64, resolveSyscall)
		assertSyscall(t, r, 279, "aarch64-linux", true)
		// MOVK w0 preserves the known low 32-bit lanes and clears high lanes.
		movk := Analyze(words(0xd2ffffe0, 0xf2bfffe0, 0x728022e0, a64BL(0x100c, 0x2000)), 0x1000, AArch64, resolveSyscall)
		assertSyscall(t, movk, 0xffff0117, "aarch64-linux", true)
	})
}

func TestUnknownClobberConditionsAndMediaDoNotKeepConstants(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode Mode
		code []byte
	}{
		{"ARM unknown", ARM, words(0xe3000181, 0xe7f000f0, armBL(0x1008, 0x2000))},
		{"ARM register clobber", ARM, words(0xe3000181, 0xe1a00001, armBL(0x1008, 0x2000))},
		{"ARM conditional assignment", ARM, words(0xe3000181, 0x03a00001, armBL(0x1008, 0x2000))},
		{"ARM media UXTB", ARM, words(0xe3000181, 0xe6ef0071, armBL(0x1008, 0x2000))},
		{"ARM call clobber", ARM, words(0xe3000181, armBL(0x1004, 0x3000), armBL(0x1008, 0x2000))},
		{"Thumb UDF", Thumb, halfwords(0xf240, 0x1081, 0xde00, 0xf000, 0xe87c)},
		{"Thumb register clobber", Thumb, halfwords(0xf240, 0x1081, 0x4608, 0xf000, 0xe87c)},
		{"Thumb IT", Thumb, halfwords(0xbf08, 0xf240, 0x1081, 0x4479, 0xf000, 0xe87a)},
		{"Thumb ITE", Thumb, halfwords(0xbf0c, 0xf240, 0x1081, 0x2101, 0xf000, 0xe87a)},
		{"Thumb SP untracked", Thumb, halfwords(0xf240, 0x1081, 0x4685, 0xb402, 0x4668, 0xf000, 0xe878)},
		{"A64 unknown", AArch64, words(0xd28022e0, 0xffffffff, a64BL(0x1008, 0x2000))},
		{"A64 load unknown", AArch64, words(0xd28022e0, 0xf9400020, a64BL(0x1008, 0x2000))},
		{"A64 MOVK needs prior value", AArch64, words(0xf28022e0, a64BL(0x1004, 0x2000))},
		{"A64 call clobber", AArch64, words(0xd28022e0, a64BL(0x1004, 0x3000), a64BL(0x1008, 0x2000))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Analyze(tc.code, 0x1000, tc.mode, func(target uint64) string {
				if target == 0x3000 {
					return "other"
				}
				return "syscall"
			})
			if len(r.Syscalls) != 0 {
				t.Fatalf("uncertain constant became syscall: %+v", r.Syscalls)
			}
		})
	}
}

func TestControlJoinsAndUnreachableFallthroughDiscardConstants(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode Mode
		code []byte
	}{
		{"ARM forward conditional join", ARM, words(0xe3000181, 0x1a000000, 0xe3a00001, armBL(0x100c, 0x2000))},
		{"ARM backward join", ARM, words(0xe3000181, armBL(0x1004, 0x2000), 0xe3a00001, 0xeafffffc)},
		{"Thumb conditional join", Thumb, halfwords(0xf240, 0x1081, 0xd000, 0x2001, 0xf000, 0xe87a)},
		{"Thumb skip data", Thumb, halfwords(0xe002, 0xf240, 0x1081, 0xbf00, 0xf000, 0xe87a)},
		{"A64 CBZ join", AArch64, words(0xd28022e0, 0xb4000041, 0xd2800020, a64BL(0x100c, 0x2000))},
		{"A64 return skips data", AArch64, words(0xd65f03c0, 0xd28022e0, a64BL(0x1008, 0x2000))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Analyze(tc.code, 0x1000, tc.mode, resolveSyscall)
			if len(r.Syscalls) != 0 {
				t.Fatalf("constant crossed a join/flow barrier: %+v", r.Syscalls)
			}
		})
	}
}

func TestCalleeSavedConstantSurvivesCall(t *testing.T) {
	r := Analyze(words(0xe3004181, armBL(0x1004, 0x3000), 0xe1a00004, armBL(0x100c, 0x2000)), 0x1000, ARM, func(target uint64) string {
		if target == 0x2000 {
			return "syscall"
		}
		return "other"
	})
	assertSyscall(t, r, 385, "arm-eabi", true)
}

func TestBoundsTruncationAndBudgets(t *testing.T) {
	for _, mode := range []Mode{ARM, Thumb, AArch64} {
		for n := 0; n < 16; n++ {
			r := Analyze(make([]byte, n), 0x1000, mode, nil)
			if r.Coverage.Bytes > n || len(r.Syscalls) != 0 {
				t.Fatalf("mode %d n %d escaped input: %+v", mode, n, r)
			}
		}
	}
	truncated := Analyze(halfwords(0xf240), 0x1000, Thumb, nil)
	if !truncated.Coverage.Truncated || truncated.Coverage.Instructions != 0 {
		t.Fatalf("partial Thumb-2 instruction accepted: %+v", truncated.Coverage)
	}
	code := words(0xe3007181, 0xef000000, 0xef000000, 0xef000000)
	instructions := AnalyzeWithOptions(code, 0x1000, ARM, nil, Options{MaxInstructions: 1})
	if !instructions.Coverage.LimitReached || instructions.Coverage.Instructions != 1 || len(instructions.Syscalls) != 0 {
		t.Fatalf("instruction budget not enforced: %+v", instructions)
	}
	bytes := AnalyzeWithOptions(code, 0x1000, ARM, nil, Options{MaxBytes: 4})
	if !bytes.Coverage.LimitReached || bytes.Coverage.Bytes != 4 {
		t.Fatalf("byte budget not enforced: %+v", bytes.Coverage)
	}
	results := AnalyzeWithOptions(code, 0x1000, ARM, nil, Options{MaxResults: 1})
	if !results.Coverage.LimitReached || len(results.Syscalls) != 1 {
		t.Fatalf("result budget not enforced: %+v", results)
	}
	for _, base := range []uint64{1, ^uint64(0) - 1} {
		if r := Analyze(code, base, ARM, nil); r.Coverage.Instructions != 0 {
			t.Fatalf("invalid base accepted: %#x", base)
		}
	}
}

func FuzzAnalyzeBounded(f *testing.F) {
	f.Add([]byte{0x40, 0xf2, 0x81, 0x10, 0x79, 0x44, 0xff, 0xf7, 0x02, 0xef}, uint8(Thumb))
	f.Add(words(0xe3007181, 0xef000000), uint8(ARM))
	f.Add(words(0xd28022e8, 0xd4000001), uint8(AArch64))
	f.Fuzz(func(t *testing.T, code []byte, rawMode uint8) {
		mode := Mode(rawMode%3 + 1)
		r := AnalyzeWithOptions(code, 0x1000, mode, nil, Options{MaxBytes: 256, MaxInstructions: 64, MaxResults: 8})
		if r.Coverage.Instructions > 64 || r.Coverage.Bytes > 256 || r.Coverage.Bytes > len(code) ||
			r.Coverage.Decoded+r.Coverage.Unknown != r.Coverage.Instructions || len(r.Calls)+len(r.Syscalls) > 8 {
			t.Fatalf("bounds/accounting failed: %+v", r)
		}
	})
}
