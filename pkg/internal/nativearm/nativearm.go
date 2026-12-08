// Package nativearm performs bounded static instruction and constant analysis
// for a deliberately supported subset of ARM, Thumb and AArch64. It does not
// execute input, prove reachability, or implement a complete control-flow graph.
package nativearm

import "strings"

type Mode uint8

const (
	ARM Mode = iota + 1
	Thumb
	AArch64
)

type Constant struct {
	Value uint64
	Known bool
}

type Call struct {
	Address     uint64
	Target      uint64
	TargetKnown bool
	TargetMode  Mode
	Name        string
	Args        []Constant
}

type Syscall struct {
	Address  uint64
	Number   uint64
	ABI      string
	FromCall bool
	Args     []Constant
}

type Coverage struct {
	Decoded      int
	Unknown      int
	Instructions int
	Bytes        int
	Conditional  int
	Truncated    bool
	LimitReached bool
}

type Result struct {
	Calls       []Call
	Syscalls    []Syscall
	Coverage    Coverage
	Limitations []string
}

type Options struct {
	MaxBytes        int
	MaxInstructions int
	MaxResults      int
}

const (
	hardMaxBytes        = 16 << 20
	hardMaxInstructions = 1 << 20
	hardMaxResults      = 16384
)

// resolveCall receives a canonical ARM code pointer: Thumb destinations have
// bit zero set, ARM destinations have it clear; AArch64 addresses are unchanged.
// This prevents an ARM PLT symbol from resolving a same-address Thumb branch.
// Call.Target remains the instruction address, with the ISA in TargetMode.
func Analyze(code []byte, base uint64, mode Mode, resolveCall func(uint64) string) Result {
	return AnalyzeWithOptions(code, base, mode, resolveCall, Options{})
}

// AnalyzeWithOptions treats code as a caller-validated instruction interval.
// The caller must exclude literal/data pools and select the correct ISA mode.
// Constants never propagate through unknown instructions, conditional IT
// instructions, known branch destinations, or unconditional flow barriers.
func AnalyzeWithOptions(code []byte, base uint64, mode Mode, resolveCall func(uint64) string, opts Options) Result {
	a := analyzer{mode: mode, resolver: resolveCall}
	a.result.Limitations = []string{
		"Static supported-instruction analysis; execution, reachability, memory contents and complete control flow are not established.",
		"Caller must provide instruction-only intervals and correct ISA mode; unknown instructions and control joins discard register constants.",
		"Call clobbers follow AAPCS/AAPCS64; stack arguments, stack pointer values and indirect memory values are unknown.",
	}
	if mode != ARM && mode != Thumb && mode != AArch64 {
		a.result.Limitations = append(a.result.Limitations, "Unsupported instruction mode.")
		return a.result
	}
	opts.MaxBytes = boundedOption(opts.MaxBytes, 4<<20, hardMaxBytes)
	opts.MaxInstructions = boundedOption(opts.MaxInstructions, 1<<18, hardMaxInstructions)
	opts.MaxResults = boundedOption(opts.MaxResults, 4096, hardMaxResults)
	a.maxResults = opts.MaxResults
	if len(code) > opts.MaxBytes {
		code = code[:opts.MaxBytes]
		a.result.Coverage.LimitReached = true
	}
	if uint64(len(code)) > ^uint64(0)-base || (mode != AArch64 && (base > 0xffffffff || uint64(len(code)) > 0x100000000-base)) ||
		(mode == Thumb && base&1 != 0) || (mode != Thumb && base&3 != 0) {
		a.result.Limitations = append(a.result.Limitations, "Invalid or misaligned instruction interval.")
		return a.result
	}
	joins := branchJoins(code, base, mode, opts.MaxInstructions)
	blocked := false
	for offset := 0; offset < len(code); {
		if a.result.Coverage.Instructions >= opts.MaxInstructions {
			a.result.Coverage.LimitReached = true
			break
		}
		width := instructionWidth(code[offset:], mode)
		if width == 0 || width > len(code)-offset {
			a.result.Coverage.Truncated = true
			break
		}
		address := base + uint64(offset)
		if joins[address] {
			a.clear()
			blocked = false
		}
		a.address, a.width = address, width
		chunk := code[offset : offset+width]
		known := false
		if blocked {
			// Decode coverage still records these bytes as unsupported. They
			// cannot contribute argument or syscall claims until a known join.
			a.clear()
		} else if mode == Thumb && a.itRemaining > 0 {
			a.itRemaining--
			a.result.Coverage.Conditional++
			a.clear()
		} else {
			switch mode {
			case ARM:
				known, blocked = a.arm(chunk)
			case Thumb:
				known, blocked = a.thumb(chunk)
			case AArch64:
				known, blocked = a.arm64(chunk)
			}
		}
		if known {
			a.result.Coverage.Decoded++
		} else {
			a.result.Coverage.Unknown++
			a.clear()
		}
		a.result.Coverage.Instructions++
		a.result.Coverage.Bytes += width
		offset += width
	}
	if a.result.Coverage.Unknown > 0 {
		a.result.Limitations = append(a.result.Limitations, "Some instruction semantics, conditional instructions, or unreachable fallthrough bytes were unsupported; affected register values are unknown.")
	}
	return a.result
}

func boundedOption(value, fallback, maximum int) int {
	if value <= 0 {
		return fallback
	}
	if value > maximum {
		return maximum
	}
	return value
}

type analyzer struct {
	mode        Mode
	resolver    func(uint64) string
	result      Result
	regs        [32]Constant
	address     uint64
	width       int
	itRemaining int
	maxResults  int
}

func (a *analyzer) clear() { a.regs = [32]Constant{} }

func (a *analyzer) get(reg uint32) Constant {
	if a.mode == AArch64 && reg == 31 {
		return Constant{Known: true} // XZR/WZR; SP is handled separately.
	}
	if a.mode != AArch64 && reg == 13 {
		return Constant{} // SP and stack contents are deliberately untracked.
	}
	if a.mode != AArch64 && reg == 15 {
		bias := uint64(8)
		if a.mode == Thumb {
			bias = 4
		}
		return Constant{Value: (a.address + bias) & 0xffffffff, Known: true}
	}
	return a.regs[reg]
}

func (a *analyzer) put(reg uint32, value Constant, word32 bool) {
	if (a.mode == AArch64 && reg == 31) || (a.mode != AArch64 && (reg == 15 || reg == 13)) {
		return
	}
	if word32 || a.mode != AArch64 {
		value.Value &= 0xffffffff
	}
	if !value.Known {
		value.Value = 0
	}
	a.regs[reg] = value
}

func (a *analyzer) constant(reg uint32, value uint64, word32 bool) {
	a.put(reg, Constant{Value: value, Known: true}, word32)
}

func (a *analyzer) add(rd, rn uint32, immediate uint64, subtract, word32, spSource bool) {
	v := a.get(rn)
	if spSource && rn == 31 {
		v = Constant{}
	}
	if subtract {
		v.Value -= immediate
	} else {
		v.Value += immediate
	}
	a.put(rd, v, word32)
}

func (a *analyzer) args(start, count int) []Constant {
	out := make([]Constant, count)
	copy(out, a.regs[start:start+count])
	return out
}

func (a *analyzer) call(target uint64, targetKnown bool, targetMode Mode) {
	if targetMode != AArch64 {
		target &^= 1
	}
	if (targetMode != Thumb && target&3 != 0) || (targetMode == Thumb && target > 0xffffffff) {
		targetKnown = false
	}
	name := ""
	if targetKnown && a.resolver != nil {
		pointer := target
		if targetMode == Thumb {
			pointer |= 1
		}
		name = a.resolver(pointer)
		if len(name) > 256 {
			name = name[:256]
		}
	}
	argc := 4
	if a.mode == AArch64 {
		argc = 8
	}
	if len(a.result.Calls)+len(a.result.Syscalls) < a.maxResults {
		a.result.Calls = append(a.result.Calls, Call{Address: a.address, Target: target, TargetKnown: targetKnown, TargetMode: targetMode, Name: name, Args: a.args(0, argc)})
	} else {
		a.result.Coverage.LimitReached = true
	}
	plain, _, _ := strings.Cut(name, "@")
	if targetKnown && plain == "syscall" && a.regs[0].Known {
		a.syscall(a.regs[0].Value, true)
	}
	a.callerClobber()
}

func (a *analyzer) syscall(number uint64, fromCall bool) {
	if len(a.result.Calls)+len(a.result.Syscalls) >= a.maxResults {
		a.result.Coverage.LimitReached = true
		return
	}
	abi, start, count := "arm-eabi", 0, 7
	if a.mode == AArch64 {
		abi, count = "aarch64-linux", 6
	}
	if fromCall {
		start++
		// Only register arguments are available; stack arguments are unknown.
		if a.mode != AArch64 {
			count = 3
		} else {
			count = 6
		}
	}
	a.result.Syscalls = append(a.result.Syscalls, Syscall{a.address, number, abi, fromCall, a.args(start, count)})
}

func (a *analyzer) svc() {
	reg := 7
	if a.mode == AArch64 {
		reg = 8
	}
	if a.regs[reg].Known {
		a.syscall(a.regs[reg].Value, false)
	}
	a.callerClobber()
}

func (a *analyzer) callerClobber() {
	if a.mode == AArch64 {
		for i := 0; i <= 18; i++ {
			a.regs[i] = Constant{}
		}
		a.regs[30] = Constant{}
		return
	}
	for _, reg := range []int{0, 1, 2, 3, 12, 14} {
		a.regs[reg] = Constant{}
	}
}
