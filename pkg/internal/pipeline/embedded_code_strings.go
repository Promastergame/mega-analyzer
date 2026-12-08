package pipeline

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

type embeddedFold struct {
	value      string
	descriptor string
	line       int
	steps      int
	source     string
}

type embeddedFoldCacheValue struct {
	value string
	ok    bool
}

var embeddedMemberRE = regexp.MustCompile(`(L[^;\s]+;->[^\s(]+\([^)]*\)[^\s]+)`)

const (
	embeddedFoldMaxSteps      = 64_000_000
	embeddedFoldMaxSites      = 2048
	embeddedFoldMaxRegisters  = 512
	embeddedFoldMaxBytes      = 8 << 20
	embeddedFoldMaxCacheBytes = 16 << 20
)

type embeddedPendingFold struct {
	value      string
	descriptor string
	steps      int
	recovered  bool
}

func embeddedPureConfig() apkloader.DalvikEmulatorConfig {
	config := apkloader.DefaultDalvikEmulatorConfig()
	config.MaxSteps = 4_000_000
	config.MaxVisitsPerOffset = 262144
	config.MaxBranches = 1_000_000
	config.MaxArrayElements = 1 << 20
	config.MaxAllocatedBytes = 8 << 20
	config.MaxStringBytes = 1 << 20
	config.MaxTraceEntries = 1
	config.MaxRecoveredValues = 1
	config.MaxCallDepth = 12
	config.MaxInterproceduralMethods = 256
	return config
}

// Fold the return of a concrete, pure call at its actual call site. The
// bytecode remains the source artifact; only the in-memory detector grammar
// gains the proven literal at move-result-object. Class names are unrestricted.
func foldEmbeddedStringCalls(ctx context.Context, index *embeddedCodeIndex, unit embeddedCodeClass) ([]byte, []embeddedFold) {
	if index == nil || index.bundle == nil || index.bundle.Resolver == nil {
		return unit.ir, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	index.foldMu.Lock()
	if index.foldCache == nil {
		index.foldCache = make(map[string]embeddedFoldCacheValue)
	}
	index.foldMu.Unlock()
	lines := strings.Split(string(unit.ir), "\n")
	var folds []embeddedFold
	preferenceAttempts := 0
	values := make(map[string]apkloader.OwnedStaticValue)
	arrayBlocks := map[string]any{}
	valueBytes := 0
	clearValues := func() { clear(values); valueBytes = 0 }
	setValue := func(register string, value apkloader.OwnedStaticValue) {
		if register == "" {
			return
		}
		valueBytes -= embeddedFoldValueBytes(values[register])
		delete(values, register)
		if value.Kind != apkloader.StaticString && value.Kind != apkloader.StaticIntegral && value.Kind != apkloader.StaticArray {
			return
		}
		cost := embeddedFoldValueBytes(value)
		if len(values) >= embeddedFoldMaxRegisters || cost > embeddedFoldMaxBytes-valueBytes {
			index.markFoldBudgeted()
			clearValues()
			return
		}
		values[register] = value
		valueBytes += cost
	}
	var pending *embeddedPendingFold
	inMethod, inPayload := false, false
	parameterWords, parameterBase := 0, -1
	normalizeRegister := func(register string) string {
		if len(register) < 2 || (register[0] != 'v' && register[0] != 'p') {
			return ""
		}
		number, err := strconv.Atoi(register[1:])
		if err != nil || number < 0 || number > 65535 {
			return ""
		}
		if register[0] == 'p' {
			if parameterBase < 0 || number >= parameterWords {
				return ""
			}
			number += parameterBase
		}
		return "v" + strconv.Itoa(number)
	}
	for i, raw := range lines {
		if ctx.Err() != nil {
			break
		}
		line := embeddedFoldLine(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, ".method ") {
			clearValues()
			pending = nil
			inMethod, inPayload = true, false
			parameterWords, parameterBase = embeddedFoldParameterWords(line), -1
			arrayBlocks = map[string]any{}
			for end := i + 1; end < len(lines); end++ {
				if strings.TrimSpace(lines[end]) == ".end method" {
					blocks, err := collectArrayDataBlocks(lines[i:end], &decryptorEmulationBudget{})
					if err == nil {
						arrayBlocks = blocks
					}
					break
				}
			}
			continue
		}
		if line == ".end method" {
			clearValues()
			pending = nil
			inMethod = false
			continue
		}
		if !inMethod {
			continue
		}
		if strings.HasPrefix(line, ".array-data ") || strings.HasPrefix(line, ".packed-switch ") || line == ".sparse-switch" {
			clearValues()
			pending = nil
			inPayload = true
			continue
		}
		if inPayload {
			if strings.HasPrefix(line, ".end ") {
				inPayload = false
			}
			continue
		}
		if strings.HasPrefix(line, ":") || strings.HasPrefix(line, ".catch") {
			clearValues()
			pending = nil
			continue
		}
		if strings.HasPrefix(line, "return") || strings.HasPrefix(line, "throw") {
			clearValues()
			pending = nil
			continue
		}
		parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
		if strings.HasPrefix(line, ".") {
			if len(parts) == 2 && (parts[0] == ".registers" || parts[0] == ".locals") {
				count, err := strconv.Atoi(parts[1])
				if err == nil && count >= 0 && count <= 65535 && parameterWords >= 0 {
					parameterBase = count
					if parts[0] == ".registers" {
						parameterBase -= parameterWords
					}
				}
			}
			continue
		}
		if len(parts) == 2 && parts[0] == "move-result-object" {
			register := normalizeRegister(parts[1])
			setValue(register, apkloader.OwnedStaticValue{})
			if pending != nil {
				setValue(register, apkloader.OwnedStaticValue{Kind: apkloader.StaticString, TypeName: "Ljava/lang/String;", String: pending.value})
				if register != "" && pending.recovered {
					lines[i] = "    const-string " + parts[1] + ", " + strconv.Quote(pending.value)
					folds = append(folds, embeddedFold{value: pending.value, descriptor: pending.descriptor, line: i + 1, steps: pending.steps})
				}
			}
			pending = nil
			continue
		}
		if len(parts) > 0 && strings.HasPrefix(parts[0], "move-result") {
			clearValues()
			pending = nil
			continue
		}
		pending = nil // Only metadata may separate an invoke and move-result.
		if len(parts) > 0 && (parts[0] == "const-string" || parts[0] == "const-string/jumbo") {
			register, literal, ok := embeddedFoldStringConstant(line)
			if !ok {
				clearValues()
				continue
			}
			if len(literal) > 1<<20 {
				index.markFoldBudgeted()
				clearValues()
				continue
			}
			setValue(normalizeRegister(register), apkloader.OwnedStaticValue{Kind: apkloader.StaticString, TypeName: "Ljava/lang/String;", String: literal})
			continue
		}
		if len(parts) == 3 && (parts[0] == "const" || parts[0] == "const/4" || parts[0] == "const/16" || parts[0] == "const/high16") {
			number, err := strconv.ParseInt(parts[2], 0, 64)
			valid := err == nil && number >= -1<<31 && number <= 1<<32-1
			if parts[0] == "const/4" {
				valid = valid && number >= -8 && number <= 7
			}
			if parts[0] == "const/16" {
				valid = valid && number >= -32768 && number <= 32767
			}
			if parts[0] == "const/high16" {
				valid = valid && number&65535 == 0
			}
			if !valid {
				clearValues()
				continue
			}
			setValue(normalizeRegister(parts[1]), apkloader.OwnedStaticValue{Kind: apkloader.StaticIntegral, TypeName: "I", Int64: int64(int32(number))})
			continue
		}
		if len(parts) == 3 && (parts[0] == "move" || parts[0] == "move/from16" || parts[0] == "move/16" || parts[0] == "move-object" || parts[0] == "move-object/from16" || parts[0] == "move-object/16") {
			value := values[normalizeRegister(parts[2])]
			if (strings.HasPrefix(parts[0], "move-object") && value.Kind != apkloader.StaticString && value.Kind != apkloader.StaticArray) || (!strings.HasPrefix(parts[0], "move-object") && value.Kind != apkloader.StaticIntegral) {
				value = apkloader.OwnedStaticValue{}
			}
			setValue(normalizeRegister(parts[1]), value)
			continue
		}
		if len(parts) == 4 && parts[0] == "new-array" && parts[3] == "[B" {
			size := values[normalizeRegister(parts[2])]
			array := apkloader.OwnedStaticValue{}
			if size.Kind == apkloader.StaticIntegral && size.Int64 >= 0 && size.Int64 <= 65536 {
				array.Kind, array.TypeName = apkloader.StaticArray, "[B"
				array.Elements = make([]apkloader.OwnedStaticValue, int(size.Int64))
				for j := range array.Elements {
					array.Elements[j] = apkloader.OwnedStaticValue{Kind: apkloader.StaticIntegral, TypeName: "B"}
				}
			}
			setValue(normalizeRegister(parts[1]), array)
			continue
		}
		if len(parts) == 3 && parts[0] == "fill-array-data" {
			register := normalizeRegister(parts[1])
			array := values[register]
			data, ok := arrayBlocks[parts[2]].([]byte)
			if !ok || array.Kind != apkloader.StaticArray || array.TypeName != "[B" || len(data) != len(array.Elements) {
				clearValues()
			} else {
				for j, b := range data {
					array.Elements[j].Int64 = int64(int8(b))
				}
			}
			continue
		}
		if len(parts) == 4 && parts[0] == "aput-byte" {
			register := normalizeRegister(parts[2])
			array, value, offset := values[register], values[normalizeRegister(parts[1])], values[normalizeRegister(parts[3])]
			if array.Kind != apkloader.StaticArray || array.TypeName != "[B" || value.Kind != apkloader.StaticIntegral || offset.Kind != apkloader.StaticIntegral || offset.Int64 < 0 || offset.Int64 >= int64(len(array.Elements)) {
				clearValues()
			} else {
				array.Elements[offset.Int64].Int64 = int64(int8(value.Int64))
			}
			continue
		}
		if line == "nop" {
			continue
		}
		if len(parts) == 3 && (parts[0] == "sget-object" || parts[0] == "sget" || parts[0] == "sget-boolean" || parts[0] == "sget-byte" || parts[0] == "sget-char" || parts[0] == "sget-short") {
			register := normalizeRegister(parts[1])
			value, known := index.bundle.Statics.Resolve(parts[2])
			if !known || parts[0] == "sget-object" && value.Kind != apkloader.StaticString || parts[0] != "sget-object" && value.Kind != apkloader.StaticIntegral {
				value = apkloader.OwnedStaticValue{}
			}
			setValue(register, value)
			if register != "" && value.Kind == apkloader.StaticString && value.Transformed && value.String != "" {
				if len(folds) >= embeddedFoldMaxSites {
					index.markFoldBudgeted()
					break
				}
				lines[i] = "    const-string " + parts[1] + ", " + strconv.Quote(value.String)
				folds = append(folds, embeddedFold{value: value.String, descriptor: parts[2], line: i + 1, source: "reconstructed_static_field"})
			}
			continue
		}
		call, ok := parseCryptoInvoke(line)
		if !ok || !strings.HasPrefix(call.opcode, "invoke-static") && !strings.HasPrefix(call.opcode, "invoke-virtual") && !strings.HasPrefix(call.opcode, "invoke-direct") {
			clearValues()
			continue
		}
		method, found := index.bundle.Resolver.Resolve(call.raw)
		if found && unit.class != nil && len(folds) < embeddedFoldMaxSites {
			if parameter, ok := embeddedPreferenceDefaultParameter(method); ok && parameter < len(call.registers) {
				if value := values[normalizeRegister(call.registers[parameter])]; value.Kind == apkloader.StaticString {
					if preferenceAttempts < 64 {
						preferenceAttempts++
						folds = append(folds, embeddedPreferenceDefaultPrefixes(ctx, index, unit, i+1, method, value.String)...)
					} else {
						index.markFoldBudgeted()
					}
				}
			}
		}
		argumentRegisters := call.registers
		if found && !method.IsStatic() && len(argumentRegisters) > 0 {
			argumentRegisters = argumentRegisters[1:]
		}
		if !found || method.ReturnType != "Ljava/lang/String;" || len(method.Parameters) > 16 || len(method.Parameters) != len(argumentRegisters) {
			clearValues()
			continue
		}
		arguments := make([]apkloader.OwnedStaticValue, len(method.Parameters))
		concrete := true
		for arg, parameter := range method.Parameters {
			value, known := values[normalizeRegister(argumentRegisters[arg])]
			if !known || (parameter != "I" && parameter != "Ljava/lang/String;" && parameter != "[B") || (parameter == "I" && value.Kind != apkloader.StaticIntegral) || (parameter == "Ljava/lang/String;" && value.Kind != apkloader.StaticString) || (parameter == "[B" && (value.Kind != apkloader.StaticArray || value.TypeName != "[B")) {
				concrete = false
				break
			}
			arguments[arg] = value
		}
		if !concrete {
			clearValues()
			continue
		}
		// The memo and the per-index step budget are shared by the scan workers.
		// The emulation itself runs unlocked so one slow call does not stall the
		// other workers; a concurrent miss on the same key repeats the work.
		key := embeddedFoldCallKey(call.raw, arguments)
		index.foldMu.Lock()
		if len(folds) >= embeddedFoldMaxSites || index.foldSteps >= embeddedFoldMaxSteps {
			index.foldBudgeted = true
			index.foldMu.Unlock()
			break
		}
		cached, seen := index.foldCache[key]
		maxSteps := embeddedPureConfig().MaxSteps
		if !seen {
			maxSteps = min(maxSteps, embeddedFoldMaxSteps-index.foldSteps)
		}
		index.foldMu.Unlock()
		steps := 0
		if !seen {
			config := embeddedPureConfig()
			config.MaxSteps = maxSteps
			evaluate := apkloader.EvaluateOwnedStaticMethod
			if !method.IsStatic() {
				evaluate = apkloader.EvaluateOwnedStatelessMethod
			}
			value, result, success := evaluate(ctx, method, index.bundle.Resolver, index.bundle.Statics, arguments, config)
			steps = result.Steps
			cached = embeddedFoldCacheValue{value: value.String, ok: success && value.Kind == apkloader.StaticString}
			index.foldMu.Lock()
			index.foldSteps += steps
			if result.Status == apkloader.DalvikEmulationBudgetExhausted {
				index.foldBudgeted = true
			}
			if len(index.foldCache) < 8192 && index.foldCacheBytes()+len(key)+len(cached.value) <= embeddedFoldMaxCacheBytes {
				index.foldCache[key] = cached
			}
			index.foldMu.Unlock()
		}
		if !cached.ok {
			if method.IsStatic() && len(folds) < embeddedFoldMaxSites {
				candidates, candidateSteps := embeddedStaticPrefixValues(ctx, index, method, arguments)
				for _, candidate := range candidates {
					if len(networkrefs.LiteralURLs(candidate.Value)) == 0 || len(folds) >= embeddedFoldMaxSites {
						continue
					}
					folds = append(folds, embeddedFold{value: candidate.Value, descriptor: fmt.Sprintf("%s prefix at DEX offset 0x%x; selected return unverified", call.raw, candidate.Offset), line: i + 1, steps: candidateSteps, source: "pure_static_prefix"})
				}
			}
			clearValues()
			continue
		}
		recovered := cached.value != "" && !(len(arguments) == 1 && arguments[0].Kind == apkloader.StaticString && cached.value == arguments[0].String)
		pending = &embeddedPendingFold{value: cached.value, descriptor: call.raw, steps: steps, recovered: recovered}
	}
	if len(folds) == 0 {
		return unit.ir, nil
	}
	return []byte(strings.Join(lines, "\n")), folds
}

// markFoldBudgeted records a bounded stop from any scan worker.
func (index *embeddedCodeIndex) markFoldBudgeted() {
	index.foldMu.Lock()
	index.foldBudgeted = true
	index.foldMu.Unlock()
}

// foldCacheBytes reports the memo size in bytes; the caller holds foldMu.
func (index *embeddedCodeIndex) foldCacheBytes() int {
	total := 0
	for key, value := range index.foldCache {
		total += len(key) + len(value.value)
	}
	return total
}

func embeddedFoldCallKey(descriptor string, arguments []apkloader.OwnedStaticValue) string {
	// Preserve the single-string key also consumed by native vault recovery.
	if len(arguments) == 1 && arguments[0].Kind == apkloader.StaticString {
		return descriptor + "\x00" + arguments[0].String
	}
	var encoded strings.Builder
	for _, argument := range arguments {
		if argument.Kind == apkloader.StaticIntegral {
			fmt.Fprintf(&encoded, "I%d;", argument.Int64)
		} else if argument.Kind == apkloader.StaticArray {
			fmt.Fprintf(&encoded, "A%s:%d:", argument.TypeName, len(argument.Elements))
			for _, element := range argument.Elements {
				fmt.Fprintf(&encoded, "%d,", element.Int64)
			}
			encoded.WriteByte(';')
		} else {
			fmt.Fprintf(&encoded, "S%d:", len(argument.String))
			encoded.WriteString(argument.String)
		}
	}
	return fmt.Sprintf("%s\x00args:%x", descriptor, sha256.Sum256([]byte(encoded.String())))
}

func embeddedFoldValueBytes(value apkloader.OwnedStaticValue) int {
	return len(value.String) + len(value.Elements)*128
}

func embeddedFoldStringConstant(line string) (string, string, bool) {
	comma := strings.IndexByte(line, ',')
	if comma < 0 {
		return "", "", false
	}
	head := strings.Fields(line[:comma])
	if len(head) != 2 {
		return "", "", false
	}
	value, err := strconv.Unquote(strings.TrimSpace(line[comma+1:]))
	return head[1], value, err == nil
}

func embeddedFoldLine(raw string) string {
	quoted, escaped := false, false
	for i, character := range raw {
		if escaped {
			escaped = false
			continue
		}
		if quoted && character == '\\' {
			escaped = true
			continue
		}
		if character == '"' {
			quoted = !quoted
		}
		if !quoted && character == '#' {
			return strings.TrimSpace(raw[:i])
		}
	}
	return strings.TrimSpace(raw)
}

func embeddedFoldParameterWords(header string) int {
	start, end := strings.IndexByte(header, '('), strings.IndexByte(header, ')')
	if start < 0 || end < start {
		return -1
	}
	words := 0
	if !strings.Contains(" "+header[:start]+" ", " static ") {
		words++
	}
	parameters := header[start+1 : end]
	for i := 0; i < len(parameters); i++ {
		array := false
		for i < len(parameters) && parameters[i] == '[' {
			array = true
			i++
		}
		if i >= len(parameters) {
			return -1
		}
		switch parameters[i] {
		case 'L':
			semicolon := strings.IndexByte(parameters[i:], ';')
			if semicolon < 0 {
				return -1
			}
			i += semicolon
		case 'J', 'D':
			if !array {
				words++
			}
		case 'Z', 'B', 'S', 'C', 'I', 'F':
		default:
			return -1
		}
		words++
	}
	return words
}

func (p *Pipeline) attachEmbeddedFolds(analysis *types.FileAnalysis, unit embeddedCodeClass, folds []embeddedFold) {
	if len(folds) == 0 {
		return
	}
	if analysis.Deobfuscation == nil {
		analysis.Deobfuscation = &types.DeobfuscationResult{}
	}
	method := types.DeobfMethod{ClassName: unit.class.Name, MethodName: "<constant-call-site-folding>"}
	for _, fold := range folds {
		analysis.RecoveredStrings = append(analysis.RecoveredStrings, fold.value)
		source := fold.source
		if source == "" {
			source = "pure_static_call"
		}
		method.RecoveredValues = append(method.RecoveredValues, types.DeobfRecoveredValue{Value: fold.value, Source: source,
			Proof: fmt.Sprintf("%s at line %d; concrete argument; bounded pure evaluation; %d steps", fold.descriptor, fold.line, fold.steps)})
		values := networkrefs.LiteralURLs(fold.value)
		if net.ParseIP(strings.TrimSpace(fold.value)) != nil || networkrefs.IsRecoveredHostname(strings.TrimSpace(fold.value)) {
			values = append(values, strings.TrimSpace(fold.value))
		}
		for _, value := range values {
			duplicate := false
			for _, ref := range analysis.NetworkReferences {
				if ref.URL == value && ref.Line == fold.line && ref.Recovered {
					duplicate = true
					break
				}
			}
			if !duplicate {
				analysis.NetworkReferences = append(analysis.NetworkReferences, types.NetworkReference{URL: value, Line: fold.line,
					Source: source + ": " + fold.descriptor, Recovered: true})
			}
		}
	}
	analysis.RecoveredStrings = dedupeStrings(analysis.RecoveredStrings)
	analysis.Deobfuscation.RecoveredStrings = len(analysis.RecoveredStrings)
	analysis.Deobfuscation.Methods = append(analysis.Deobfuscation.Methods, method)
	p.codeRecoverySummary().DecodedStrings += len(folds)
}

// Replacing the detector view must not count primary classes/files twice.
func (p *Pipeline) replaceEmbeddedAnalysis(analysis *types.FileAnalysis) {
	gateFileMatches(analysis)
	if p.userFeedback != nil {
		keywords := make([]string, len(analysis.Matches))
		for i, match := range analysis.Matches {
			keywords[i] = match.Pattern
		}
		if p.userFeedback.ShouldFilterOut(analysis.Path, keywords) {
			return
		}
		if p.userFeedback.ShouldBoost(analysis.Path, keywords) {
			analysis.Importance = int(float64(analysis.Importance) * 1.2)
			for i := range analysis.Matches {
				analysis.Matches[i].IsCritical = true
			}
		}
	}
	if !analysis.IsAppCode {
		filterNonAppProtectionMatches(analysis)
	}
	old := p.result.Files[analysis.Path]
	if old != nil {
		p.result.Stats.TotalMatches -= len(old.Matches)
		p.stats.MatchesTotal.Add(-int64(len(old.Matches)))
		for _, match := range old.Matches {
			p.result.MatchesByCategory[match.Category]--
			if match.IsCritical {
				p.result.Stats.CriticalMatches--
				p.stats.CriticalCount.Add(-1)
			}
		}
	} else {
		p.stats.FindingsBearing.Add(1)
	}
	p.result.Files[analysis.Path] = analysis
	p.result.Stats.TotalMatches += len(analysis.Matches)
	p.stats.MatchesTotal.Add(int64(len(analysis.Matches)))
	for _, match := range analysis.Matches {
		p.result.MatchesByCategory[match.Category]++
		if match.IsCritical {
			p.result.Stats.CriticalMatches++
			p.stats.CriticalCount.Add(1)
		}
	}
}
