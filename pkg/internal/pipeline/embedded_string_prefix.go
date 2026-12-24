package pipeline

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

// foldEmbeddedStringPrefixes retains concrete values built before a method
// reaches an unknown operation. A URL assembled before a connectivity probe is
// an endpoint candidate even though the selected return cannot be determined.
// Only the local invoke result is substituted; no selected return is invented.
func foldEmbeddedStringPrefixes(ctx context.Context, index *embeddedCodeIndex, unit embeddedCodeClass, view []byte) ([]byte, []embeddedFold) {
	if index == nil || index.bundle == nil || index.bundle.Resolver == nil || unit.class == nil {
		return view, nil
	}
	lines := strings.Split(string(view), "\n")
	var folds []embeddedFold
	attempts := 0
	for mi := range unit.class.Methods {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		smali := &unit.class.Methods[mi]
		if smali.Params != "" || smali.ReturnType != "Ljava/lang/String;" || !smali.Access.IsStatic() ||
			!strings.Contains(strings.Join(smali.Body, "\n"), "Ljava/lang/StringBuilder;->toString()Ljava/lang/String;") {
			continue
		}
		if attempts >= 32 {
			index.markFoldBudgeted()
			break
		}
		attempts++
		descriptor := smali.FullSignature("L" + serviceClassDescriptor(unit.class.Name) + ";")
		method, found := index.bundle.Resolver.Resolve(descriptor)
		if !found {
			continue
		}
		values, steps := embeddedStaticPrefixValues(ctx, index, method, nil)
		invokeLines := embeddedPrefixInvokeLines(method, smali)
		seen := make(map[string]bool)
		replaced := make(map[int]bool)
		variants := make(map[uint32]map[string]bool)
		for _, value := range values {
			if variants[value.Offset] == nil {
				variants[value.Offset] = make(map[string]bool)
			}
			variants[value.Offset][value.Value] = true
		}
		for _, value := range values {
			if len(networkrefs.LiteralURLs(value.Value)) == 0 {
				continue
			}
			line := invokeLines[value.Offset]
			if line <= 0 || line > len(lines) {
				continue
			}
			key := fmt.Sprintf("%d\x00%s", value.Offset, value.Value)
			if seen[key] {
				continue
			}
			seen[key] = true
			// The following move-result-object is still the exact local value
			// at this point; later control flow remains untouched. Multiple
			// loop values at the same site stay in RecoveredStrings separately.
			resultLine := embeddedPrefixResultLine(lines, line)
			if resultLine > 0 && !replaced[resultLine] && len(variants[value.Offset]) == 1 {
				parts := strings.Fields(strings.TrimSpace(lines[resultLine-1]))
				if len(parts) == 2 && parts[0] == "move-result-object" {
					lines[resultLine-1] = "    const-string " + parts[1] + ", " + strconv.Quote(value.Value)
					replaced[resultLine] = true
				}
			}
			folds = append(folds, embeddedFold{value: value.Value, line: line,
				descriptor: fmt.Sprintf("%s at DEX offset 0x%x; concrete prefix before any unknown effect (selected return unverified)", descriptor, value.Offset), steps: steps})
		}
	}
	if len(folds) == 0 {
		return view, nil
	}
	return []byte(strings.Join(lines, "\n")), folds
}

// embeddedStaticPrefixValues is also usable for a concrete call site whose
// complete method is ineligible because a later instruction has side effects.
// Such values must be inventoried as candidates, never used as the call return.
func embeddedStaticPrefixValues(ctx context.Context, index *embeddedCodeIndex, method apkloader.OwnedDEXMethod, arguments []apkloader.OwnedStaticValue) ([]apkloader.DalvikRecoveredValue, int) {
	if index == nil || index.bundle == nil || index.bundle.Resolver == nil || !method.IsStatic() {
		return nil, 0
	}
	index.foldMu.Lock()
	remaining := embeddedFoldMaxSteps - index.foldSteps
	index.foldMu.Unlock()
	if remaining <= 0 {
		index.markFoldBudgeted()
		return nil, 0
	}
	config := embeddedPureConfig()
	config.MaxSteps = min(config.MaxSteps, remaining)
	config.MaxCallDepth = 16
	config.MaxInterproceduralMethods = 256
	config.MaxAllocations = 2048
	config.MaxRecoveredValues = 32
	result := apkloader.EvaluateOwnedStaticPrefix(ctx, method, index.bundle.Resolver, index.bundle.Statics, arguments, config)
	index.foldMu.Lock()
	index.foldSteps += result.Steps
	if result.Status == apkloader.DalvikEmulationBudgetExhausted {
		index.foldBudgeted = true
	}
	index.foldMu.Unlock()
	return result.RecoveredValues, result.Steps
}

// Pair emitted invokes with the original owned instruction order. Requiring
// exact descriptors prevents a synthetic or shortened view inventing a line.
func embeddedPrefixInvokeLines(method apkloader.OwnedDEXMethod, smali *types.SmaliMethod) map[uint32]int {
	out := make(map[uint32]int)
	if smali == nil {
		return out
	}
	var calls []apkloader.RawInsn
	for _, instruction := range method.RawInsns {
		if instruction.IsInvoke() {
			calls = append(calls, instruction)
		}
	}
	if len(calls) != len(smali.Invokes) {
		return out
	}
	for i, instruction := range calls {
		reference, found := method.References.Methods[instruction.RefIdx]
		invoke := smali.Invokes[i]
		signature := "L" + serviceClassDescriptor(invoke.Class) + ";->" + invoke.Method + "(" + invoke.Params + ")" + invoke.ReturnType
		if call, ok := parseCryptoInvoke(invoke.Raw); ok {
			if call.raw != signature {
				return map[uint32]int{}
			}
		}
		if !found || reference.Descriptor() != signature {
			return map[uint32]int{}
		}
		out[instruction.Offset] = smali.Invokes[i].Line
	}
	return out
}

func embeddedPrefixResultLine(lines []string, invokeLine int) int {
	for i := invokeLine; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ".line ") {
			continue
		}
		if strings.HasPrefix(line, "move-result-object ") {
			return i + 1
		}
		return 0
	}
	return 0
}

// A preference wrapper lends only the literal default candidate of its getter.
// Its return may be overridden by a runtime preference and is never folded.
func embeddedPreferenceDefaultParameter(method apkloader.OwnedDEXMethod) (int, bool) {
	if !method.IsStatic() || method.ReturnType != "Ljava/lang/String;" || len(method.RawInsns) > 64 || method.RegistersSize < method.InsSize || int(method.InsSize) != len(method.Parameters) {
		return 0, false
	}
	origins := make(map[int16]int)
	for i, parameter := range method.Parameters {
		if parameter == "Ljava/lang/String;" {
			origins[int16(int(method.RegistersSize-method.InsSize)+i)] = i + 1
		}
	}
	const resultOrigin = -1
	getterDefault, pending := 0, 0
	for _, instruction := range apkloader.LowerToMIR(method.RawInsns) {
		switch instruction.Kind {
		case apkloader.MIR_NOP:
			continue
		case apkloader.MIR_INVOKE:
			pending = 0
			ref, ok := method.References.Methods[instruction.RefIdx]
			if !ok {
				return 0, false
			}
			if ref.Descriptor() == "Landroid/content/SharedPreferences;->getString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;" {
				args := instruction.Args()
				if explicit := method.InvokeArgs[instruction.Offset]; len(explicit) > 0 {
					args = explicit
				}
				if getterDefault != 0 || len(args) != 3 || origins[int16(args[2])] <= 0 {
					return 0, false
				}
				getterDefault, pending = origins[int16(args[2])], resultOrigin
			} else if getterDefault != 0 {
				return 0, false // The getter result must be returned without another effect.
			}
		case apkloader.MIR_MOVE_RESULT:
			delete(origins, instruction.Dst)
			if pending != 0 {
				origins[instruction.Dst] = pending
			}
			pending = 0
		case apkloader.MIR_MOVE:
			origin := origins[instruction.Src1]
			delete(origins, instruction.Dst)
			if origin != 0 {
				origins[instruction.Dst] = origin
			}
			pending = 0
		case apkloader.MIR_RETURN:
			return getterDefault - 1, getterDefault > 0 && origins[instruction.Src1] == resultOrigin
		case apkloader.MIR_CONST, apkloader.MIR_FIELD_GET:
			delete(origins, instruction.Dst)
			pending = 0
		default:
			return 0, false
		}
	}
	return 0, false
}

// Evaluate the bounded caller path from a proven getter's default to a later
// decoder argument. The synthetic slice has no invented unknown registers: any
// dependency on an earlier value or effect makes ordinary pure evaluation stop.
func embeddedPreferenceDefaultPrefixes(ctx context.Context, index *embeddedCodeIndex, unit embeddedCodeClass, getterLine int, getter apkloader.OwnedDEXMethod, defaultValue string) []embeddedFold {
	if ctx != nil && ctx.Err() != nil {
		return nil
	}
	var caller apkloader.OwnedDEXMethod
	var locations map[uint32]int
	for i := range unit.class.Methods {
		smali := &unit.class.Methods[i]
		if getterLine < smali.LineStart || getterLine > smali.LineEnd {
			continue
		}
		var found bool
		caller, found = index.bundle.Resolver.Resolve(smali.FullSignature("L" + serviceClassDescriptor(unit.class.Name) + ";"))
		if !found {
			return nil
		}
		locations = embeddedPrefixInvokeLines(caller, smali)
		break
	}
	start := -1
	for i, raw := range caller.RawInsns {
		if raw.IsInvoke() && locations[raw.Offset] == getterLine && caller.References.Methods[raw.RefIdx].Descriptor() == getter.Descriptor() {
			start = i + 1
			break
		}
	}
	if start < 0 || start >= len(caller.RawInsns) || caller.RawInsns[start].Op != 0x0c {
		return nil
	}
	var folds []embeddedFold
	attempts := 0
	for end := start + 1; end < len(caller.RawInsns) && end-start <= 128 && len(folds) < 8; end++ {
		raw := caller.RawInsns[end]
		if !raw.IsInvoke() {
			continue
		}
		ref, found := caller.References.Methods[raw.RefIdx]
		if !found {
			continue
		}
		method, found := index.bundle.Resolver.Resolve(ref.Descriptor())
		if !found || !method.IsStatic() || method.ReturnType != "Ljava/lang/String;" || len(method.Parameters) != 1 || method.Parameters[0] != "Ljava/lang/String;" {
			continue
		}
		mir := apkloader.LowerToMIR([]apkloader.RawInsn{raw})[0]
		args := mir.Args()
		if explicit := caller.InvokeArgs[raw.Offset]; len(explicit) > 0 {
			args = explicit
		}
		if len(args) != 1 || locations[raw.Offset] <= 0 {
			continue
		}
		if attempts >= 8 {
			index.markFoldBudgeted()
			break
		}
		attempts++
		slice := caller
		slice.AccessFlags, slice.Parameters, slice.InsSize, slice.ReturnType = 8, nil, 0, "Ljava/lang/String;"
		slice.RawInsns = append([]apkloader.RawInsn(nil), caller.RawInsns[start:end+1]...)
		literal := apkloader.DecodeMethodIR([]uint16{0x001a, 0}, nil)[0]
		literal.Offset, literal.Regs[0] = slice.RawInsns[0].Offset, slice.RawInsns[0].Regs[0]
		slice.RawInsns[0] = literal
		ret := apkloader.DecodeMethodIR([]uint16{0x0011}, nil)[0]
		ret.Offset, ret.Regs[0] = raw.Offset, args[0]
		slice.RawInsns[len(slice.RawInsns)-1] = ret
		slice.References.Strings = make(map[uint32]string, len(caller.References.Strings)+1)
		for key, value := range caller.References.Strings {
			slice.References.Strings[key] = value
		}
		free := uint32(0)
		for {
			if _, exists := slice.References.Strings[free]; !exists {
				break
			}
			free++
		}
		slice.RawInsns[0].RefIdx, slice.References.Strings[free] = free, defaultValue
		index.foldMu.Lock()
		remaining := embeddedFoldMaxSteps - index.foldSteps
		index.foldMu.Unlock()
		if remaining <= 0 {
			index.markFoldBudgeted()
			break
		}
		config := embeddedPureConfig()
		config.MaxSteps = min(config.MaxSteps, remaining)
		argument, result, ok := apkloader.EvaluateOwnedStaticMethod(ctx, slice, index.bundle.Resolver, index.bundle.Statics, nil, config)
		index.foldMu.Lock()
		index.foldSteps += result.Steps
		if result.Status == apkloader.DalvikEmulationBudgetExhausted {
			index.foldBudgeted = true
		}
		index.foldMu.Unlock()
		if !ok || argument.Kind != apkloader.StaticString {
			continue
		}
		candidates, steps := embeddedStaticPrefixValues(ctx, index, method, []apkloader.OwnedStaticValue{argument})
		for _, candidate := range candidates {
			if len(networkrefs.LiteralURLs(candidate.Value)) == 0 || len(folds) >= 8 {
				continue
			}
			folds = append(folds, embeddedFold{value: candidate.Value, line: locations[raw.Offset], source: "pure_static_prefix", steps: steps + result.Steps,
				descriptor: fmt.Sprintf("%s prefix at DEX offset 0x%x; SharedPreferences literal default candidate from %s at line %d; runtime override and selected return unverified", ref.Descriptor(), candidate.Offset, getter.Descriptor(), getterLine)})
		}
	}
	return folds
}
