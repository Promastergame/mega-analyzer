package apkloader

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"
)

func xorLoopTestMethod(t testing.TB, changes map[string]string) OwnedDEXMethod {
	t.Helper()
	source := `.class public Lfixture/Xor;
.super Ljava/lang/Object;
.method public static decode([B[B)[B
 .registers 7
 array-length v0, p0
 new-array v1, v0, [B
 const/4 v2, 0
 if-ge v2, v0, :done
 :loop
 aget-byte v3, p0, v2
 array-length v4, p1
 rem-int v4, v2, v4
 aget-byte v4, p1, v4
 xor-int/2addr v3, v4
 int-to-byte v3, v3
 aput-byte v3, v1, v2
 add-int/lit8 v2, v2, 1
 array-length v0, p0
 if-lt v2, v0, :loop
 :done
 return-object v1
.end method
`
	for from, to := range changes {
		source = strings.ReplaceAll(source, from, to)
	}
	data, _, err := AssembleSmaliText("Xor.smali", source, 28)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := CollectDEXOwnedBundleBytes(context.Background(), data, OwnedDEXOptions{EnableHyperion: true, MinCandidateScore: 2, MaxOwnedCodeUnits: 1 << 20}, nil)
	if err != nil {
		t.Fatal(err)
	}
	method, found := bundle.Resolver.Resolve("Lfixture/Xor;->decode([B[B)[B")
	if !found {
		t.Fatal("XOR test method was not indexed")
	}
	return method
}

func xorLoopTestArgs(size int) []OwnedStaticValue {
	args := []OwnedStaticValue{{Kind: StaticArray, TypeName: "[B", Elements: make([]OwnedStaticValue, size)}, {Kind: StaticArray, TypeName: "[B", Elements: make([]OwnedStaticValue, 11)}}
	for ai := range args {
		for i := range args[ai].Elements {
			args[ai].Elements[i] = OwnedStaticValue{Kind: StaticIntegral, Int64: int64(int8(i*37 + ai*19)), Transformed: i%3 == 0, Operations: []string{"fixture-input"}}
		}
	}
	return args
}

func xorLoopTestConfig() DalvikEmulatorConfig {
	c := DefaultDalvikEmulatorConfig()
	c.MaxSteps = 4_000_000
	c.MaxVisitsPerOffset = 1_000_000
	c.MaxBranches = 1_000_000
	c.MaxArrayElements = 1 << 20
	c.MaxAllocatedBytes = 64 << 20
	c.MaxTraceEntries = 1
	return c
}

func TestDalvikXORFastPathMatchesInterpreterBytesAndProvenance(t *testing.T) {
	method := xorLoopTestMethod(t, nil)
	for _, size := range []int{0, 1, 2, 3, 7, 257, 4096} {
		args := xorLoopTestArgs(size)
		config := xorLoopTestConfig()
		fast, fr, fok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
		config.DisableXORFastPath = true
		slow, sr, sok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
		if fok != sok || fr.Status != sr.Status || !reflect.DeepEqual(fast, slow) {
			t.Fatalf("size %d differs: fast=%+v/%v slow=%+v/%v", size, fr, fok, sr, sok)
		}
		if size > 7 && fr.NativeXORBytes == 0 {
			t.Fatalf("size %d did not use proven native path: %+v", size, fr)
		}
		if fr.Steps-fr.NativeXORBytes+fr.ReplacedMIRSteps != sr.Steps {
			t.Fatalf("equivalent MIR accounting differs for size %d: fast=%+v slow=%+v", size, fr, sr)
		}
		for i, v := range fast.Elements {
			want := int64(int8(args[0].Elements[i].Int64 ^ args[1].Elements[i%len(args[1].Elements)].Int64))
			if v.Int64 != want {
				t.Fatalf("byte %d = %d, want %d", i, v.Int64, want)
			}
		}
	}
}

func TestDalvikXORFastPathRejectsUnprovenLoops(t *testing.T) {
	for name, change := range map[string]map[string]string{
		"alias-output-input":     {"new-array v1, v0, [B": "new-array v1, v0, [B\n move-object v1, p0"},
		"other-operation":        {"xor-int/2addr v3, v4": "add-int/2addr v3, v4"},
		"other-conversion":       {"int-to-byte v3, v3": "int-to-char v3, v3"},
		"interior-equality-exit": {"add-int/lit8 v2, v2, 1": "const/4 v0, 5\n if-eq v2, v0, :done\n add-int/lit8 v2, v2, 1"},
		"unknown-loop-effect":    {"add-int/lit8 v2, v2, 1": "invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;\n add-int/lit8 v2, v2, 1"},
		"stride-two":             {"add-int/lit8 v2, v2, 1": "add-int/lit8 v2, v2, 2"},
	} {
		t.Run(name, func(t *testing.T) {
			method := xorLoopTestMethod(t, change)
			args := xorLoopTestArgs(32)
			config := xorLoopTestConfig()
			fast, fr, fok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
			config.DisableXORFastPath = true
			slow, sr, sok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
			if fr.NativeXORBytes != 0 || fok != sok || fr.Status != sr.Status || fr.Steps != sr.Steps || !reflect.DeepEqual(fast, slow) {
				t.Fatalf("unproven path changed behavior: fast=%+v/%v slow=%+v/%v", fr, fok, sr, sok)
			}
		})
	}
}

func TestDalvikXORFastPathReentryRevalidatesLoopProof(t *testing.T) {
	method := xorLoopTestMethod(t, map[string]string{
		".registers 7":              ".registers 8",
		"if-ge v2, v0, :done":       "const/4 v5, 0\n if-ge v2, v0, :done",
		"aput-byte v3, v1, v2":      "aput-byte v3, v1, v2\n if-nez v5, :return",
		" :done\n return-object v1": " :done\n const/4 v5, 1\n const/16 v2, 17\n const/16 v3, 42\n aput-byte v3, v1, v2\n const/16 v2, 16\n goto :loop\n :return\n return-object v1",
	})
	args := xorLoopTestArgs(64)
	config := xorLoopTestConfig()
	fast, fr, fok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
	config.DisableXORFastPath = true
	slow, sr, sok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
	if !fok || !sok || fr.NativeXORBytes == 0 || fr.NativeXORBytes > len(args[0].Elements) || !reflect.DeepEqual(fast, slow) {
		t.Fatalf("reentered loop reused a stale proof: native=%d fast_ok=%v slow_ok=%v fast_status=%s/%s slow_status=%s/%s", fr.NativeXORBytes, fok, sok, fr.Status, fr.StopReason, sr.Status, sr.StopReason)
	}
	if fast.Elements[17].Int64 != 42 {
		t.Fatal("second pass overwrote an unreachable byte")
	}
	if fr.Steps-fr.NativeXORBytes+fr.ReplacedMIRSteps != sr.Steps {
		t.Fatal("reentry changed equivalent instruction accounting")
	}
}

func TestDalvikXORFastPathPreservesPostLoopScratchRegisters(t *testing.T) {
	for name, tail := range map[string]string{
		"last-output-byte": "const/4 v2, 0\n aput-byte v3, v1, v2",
		"last-key-byte":    "const/4 v2, 0\n aput-byte v4, v1, v2",
		"final-index":      "const/4 v3, 0\n aput-byte v2, v1, v3",
		"last-length":      "const/4 v2, 0\n aput-byte v0, v1, v2",
		"checksum":         "xor-int/2addr v3, v4\n xor-int/2addr v3, v2\n const/4 v2, 0\n aput-byte v3, v1, v2",
	} {
		t.Run(name, func(t *testing.T) {
			method := xorLoopTestMethod(t, map[string]string{"return-object v1": tail + "\n return-object v1"})
			args := xorLoopTestArgs(257)
			config := xorLoopTestConfig()
			fast, fr, fok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
			config.DisableXORFastPath = true
			slow, _, sok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
			if !fok || !sok || fr.NativeXORBytes == 0 || !reflect.DeepEqual(fast, slow) {
				t.Fatalf("post-loop scratch changed output/provenance: fast=%+v fast_ok=%v slow_ok=%v", fr, fok, sok)
			}
		})
	}
}

func TestDalvikXORFastPathRejectsChangingReadBeforeWriteScratch(t *testing.T) {
	method := xorLoopTestMethod(t, map[string]string{
		".registers 7":           ".registers 8",
		"if-ge v2, v0, :done":    "const/4 v5, 0\n if-ge v2, v0, :done",
		"add-int/lit8 v2, v2, 1": "add-int/lit8 v5, v5, 1\n add-int/lit8 v2, v2, 1",
		"return-object v1":       "const/4 v2, 0\n aput-byte v5, v1, v2\n return-object v1",
	})
	args := xorLoopTestArgs(64)
	config := xorLoopTestConfig()
	fast, fr, fok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
	config.DisableXORFastPath = true
	slow, sr, sok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
	if !fok || !sok || fr.NativeXORBytes != 0 || fr.Steps != sr.Steps || !reflect.DeepEqual(fast, slow) {
		t.Fatalf("changing live scratch register was skipped: fast=%+v slow=%+v", fr, sr)
	}
}

func TestDalvikXORFastPathInterpreterBranchAndVisitLimits(t *testing.T) {
	method := xorLoopTestMethod(t, nil)
	args := xorLoopTestArgs(257)
	for _, which := range []string{"branches", "visits"} {
		t.Run(which, func(t *testing.T) {
			config := xorLoopTestConfig()
			config.MaxSteps = 5000
			if which == "branches" {
				config.MaxBranches = 8
			} else {
				config.MaxVisitsPerOffset = 8
			}
			fast, fr, fok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
			config.DisableXORFastPath = true
			_, sr, sok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
			if !fok || fr.NativeXORBytes == 0 || fr.Steps > 5000 || sok || sr.Status != DalvikEmulationBudgetExhausted {
				t.Fatalf("physical %s limits or native byte accounting changed: fast=%+v/%v slow=%+v/%v", which, fr, fok, sr, sok)
			}
			if len(fast.Elements) != 257 || fr.Steps-fr.NativeXORBytes+fr.ReplacedMIRSteps <= sr.Steps {
				t.Fatalf("native work did not account for omitted interpreter visits: %+v", fr)
			}
			config.DisableXORFastPath = false
			if which == "branches" {
				config.MaxBranches = 1
			} else {
				config.MaxVisitsPerOffset = 1
			}
			_, tiny, ok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
			if ok || tiny.Status != DalvikEmulationBudgetExhausted || tiny.NativeXORBytes != 0 {
				t.Fatalf("unproven native path bypassed initial %s budget: %+v", which, tiny)
			}
		})
	}
}

func TestDalvikXORFastPathChargesBoundedByteWork(t *testing.T) {
	method := xorLoopTestMethod(t, nil)
	args := xorLoopTestArgs(4096)
	config := xorLoopTestConfig()
	config.MaxSteps = 128
	_, result, ok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
	if ok || result.Status != DalvikEmulationBudgetExhausted || result.Steps != 128 || result.NativeXORBytes == 0 {
		t.Fatalf("native byte budget was ignored: %+v", result)
	}
	config = xorLoopTestConfig()
	config.MaxSteps = 5000
	_, result, ok = EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config)
	if !ok || result.NativeXORBytes == 0 || result.ReplacedMIRSteps <= result.Steps {
		t.Fatalf("valid native work consumed interpreter-only steps: %+v", result)
	}
	config.DisableXORFastPath = true
	if _, slow, ok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config); ok || slow.Status != DalvikEmulationBudgetExhausted {
		t.Fatalf("fixture did not demonstrate former interpreter budget: %+v", slow)
	}
}

type xorCancelContext struct {
	context.Context
	checks, after int
}

func (c *xorCancelContext) Err() error {
	c.checks++
	if c.checks >= c.after {
		return context.Canceled
	}
	return nil
}
func TestDalvikXORFastPathCancellation(t *testing.T) {
	method := xorLoopTestMethod(t, nil)
	args := xorLoopTestArgs(512)
	ctx := &xorCancelContext{Context: context.Background(), after: 6}
	_, result, ok := EvaluateOwnedStaticMethod(ctx, method, nil, nil, args, xorLoopTestConfig())
	if ok || result.Status != DalvikEmulationCancelled || result.NativeXORBytes == 0 || result.NativeXORBytes >= 512 {
		t.Fatalf("native work ignored bounded cancellation: %+v checks=%d", result, ctx.checks)
	}
}

// The optional local fixture is parsed as bytes. No APK/DEX code or endpoint
// is executed by a VM or the host, and no data is fetched.
func TestDalvikXORFastPathExternalDEX(t *testing.T) {
	path, descriptor := os.Getenv("MEGA_TEST_XOR_FAST_DEX"), os.Getenv("MEGA_TEST_XOR_FAST_METHOD")
	if path == "" || descriptor == "" {
		t.Skip("set an inert DEX fixture and method descriptor")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := CollectDEXOwnedBundleBytes(context.Background(), data, OwnedDEXOptions{EnableHyperion: true, MinCandidateScore: 2, MaxReachableDepth: 4, MaxReachableMethods: 4096, MaxOwnedCodeUnits: 4 << 20, IncludeStringCryptoHelpers: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	method, found := bundle.Resolver.Resolve(descriptor)
	if !found {
		t.Fatal("external XOR method is not owned")
	}
	args := xorLoopTestArgs(16384)
	if len(method.Parameters) == 2 && method.Parameters[1] == "Ljava/lang/String;" {
		args[1] = OwnedStaticValue{Kind: StaticString, String: "static-key-123"}
	}
	config := xorLoopTestConfig()
	config.MaxSteps = 16_000_000
	fast, fr, fok := EvaluateOwnedStaticMethod(context.Background(), method, bundle.Resolver, bundle.Statics, args, config)
	config.DisableXORFastPath = true
	slow, sr, sok := EvaluateOwnedStaticMethod(context.Background(), method, bundle.Resolver, bundle.Statics, args, config)
	if !fok || !sok || !reflect.DeepEqual(fast, slow) || fr.NativeXORBytes == 0 || fr.Steps-fr.NativeXORBytes+fr.ReplacedMIRSteps != sr.Steps {
		t.Fatalf("real decoder differs: fast=%+v/%v slow=%+v/%v", fr, fok, sr, sok)
	}
	t.Logf("bytes=%d native=%d charged=%d replaced_mir=%d interpreter=%d", len(fast.Elements), fr.NativeXORBytes, fr.Steps, fr.ReplacedMIRSteps, sr.Steps)
}

func BenchmarkDalvikXORLoop(b *testing.B) {
	method := xorLoopTestMethod(b, nil)
	args := xorLoopTestArgs(16384)
	for _, disabled := range []bool{true, false} {
		name := "native"
		if disabled {
			name = "interpreter"
		}
		b.Run(name, func(b *testing.B) {
			config := xorLoopTestConfig()
			config.DisableXORFastPath = disabled
			b.ReportAllocs()
			b.SetBytes(16384)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, _, ok := EvaluateOwnedStaticMethod(context.Background(), method, nil, nil, args, config); !ok {
					b.Fatal("XOR evaluation failed")
				}
			}
		})
	}
}
