package pipeline

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image/png"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/cfg"
	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/types"
)

const (
	staticXORAssetMaxBytes         = 256 << 10
	staticXORAssetMaxTotal         = 2 << 20
	staticXORAssetMaxCount         = 48
	staticXORAssetMaxSteps         = 32_000_000
	staticXORAssetMaxStepsPerAsset = 24_000_000
)

// staticRecoveredAsset is inert data. Source and Line name the call site which
// supplies the asset name; Loader/Decryptor retain the independently evaluated
// byte transformation. Kind is determined from the result, never the suffix.
type staticRecoveredAsset struct {
	Name, Source, Loader, Decryptor, Kind, Proof string
	Owner, ParentSHA256                          string
	Line                                         int
	Data                                         []byte
}

type staticXORHelper struct {
	descriptor string
	bytesArg   int
	keyArg     int
}

type staticXORLoader struct {
	descriptor    string
	nameWord      int
	name          string
	source        string
	line          int
	key           string
	helper        staticXORHelper
	returnsHelper bool
}

// recoverStaticXORAssets uses the same bounded, pure DEX evaluator as string
// recovery. The apparent XOR formula only selects candidates: every accepted
// asset is actually transformed by the exact owned method, so a decoy XOR block,
// a different loop bound, or an additional transform cannot invent plaintext.
func recoverStaticXORAssets(ctx context.Context, index *embeddedCodeIndex, assets map[string][]byte) []staticRecoveredAsset {
	if ctx == nil {
		ctx = context.Background()
	}
	if index == nil || index.bundle == nil || index.bundle.Resolver == nil || len(assets) == 0 || ctx.Err() != nil {
		return nil
	}
	helpers := staticXORHelpers(index)
	if len(helpers) == 0 {
		return nil
	}
	loaders := staticXORLoaders(ctx, index, helpers)
	if len(loaders) == 0 {
		return nil
	}
	var recovered []staticRecoveredAsset
	seen := make(map[string]bool)
	bytesRead, steps := 0, 0
	recoverOne := func(loader staticXORLoader, name, source string, line int, decoder, selection string) {
		name = strings.TrimPrefix(name, "assets/")
		if !staticXORAssetName(name) || ctx.Err() != nil {
			return
		}
		identity := name + "\x00" + loader.helper.descriptor + "\x00" + loader.key + "\x00" + decoder
		if seen[identity] {
			return
		}
		if len(recovered) >= staticXORAssetMaxCount || steps >= staticXORAssetMaxSteps {
			index.staticAssetBudgeted = true
			return
		}
		seen[identity] = true
		data, exists := assets[name]
		if !exists {
			data, exists = assets["assets/"+name]
		}
		if !exists || len(data) == 0 {
			return
		}
		if len(data) > staticXORAssetMaxBytes || bytesRead+len(data) > staticXORAssetMaxTotal {
			index.staticAssetBudgeted = true
			return
		}
		method, exists := index.bundle.Resolver.Resolve(loader.helper.descriptor)
		if !exists {
			return
		}
		arguments := make([]apkloader.OwnedStaticValue, 2)
		arguments[loader.helper.keyArg] = apkloader.OwnedStaticValue{Kind: apkloader.StaticString, String: loader.key}
		array := apkloader.OwnedStaticValue{Kind: apkloader.StaticArray, TypeName: "[B", Elements: make([]apkloader.OwnedStaticValue, len(data))}
		for i, value := range data {
			array.Elements[i] = apkloader.OwnedStaticValue{Kind: apkloader.StaticIntegral, TypeName: "B", Int64: int64(int8(value))}
		}
		arguments[loader.helper.bytesArg] = array
		config := embeddedPureConfig()
		config.MaxSteps = min(staticXORAssetMaxStepsPerAsset, staticXORAssetMaxSteps-steps)
		config.MaxVisitsPerOffset = 1 << 20
		config.MaxBranches = 4_000_000
		bytesRead += len(data)
		value, outcome, ok := apkloader.EvaluateOwnedStaticMethod(ctx, method, index.bundle.Resolver, index.bundle.Statics, arguments, config)
		steps += outcome.Steps
		if outcome.Status == apkloader.DalvikEmulationBudgetExhausted {
			index.staticAssetBudgeted = true
		}
		if ok && len(value.Elements) > staticXORAssetMaxBytes {
			index.staticAssetBudgeted = true
		}
		if !ok || value.Kind != apkloader.StaticArray || value.TypeName != "[B" || len(value.Elements) > staticXORAssetMaxBytes {
			return
		}
		plain := make([]byte, len(value.Elements))
		for i, element := range value.Elements {
			if element.Kind != apkloader.StaticIntegral {
				return
			}
			plain[i] = byte(element.Int64)
		}
		cryptoLayer := ""
		if decoder != "" && steps >= staticXORAssetMaxSteps {
			index.staticAssetBudgeted = true
		}
		if decoder != "" && utf8.Valid(plain) && steps < staticXORAssetMaxSteps {
			if target, found := index.bundle.Resolver.Resolve(decoder); found {
				config.MaxSteps = min(embeddedPureConfig().MaxSteps, staticXORAssetMaxSteps-steps)
				arguments := []apkloader.OwnedStaticValue{{Kind: apkloader.StaticString, String: string(plain)}}
				var value apkloader.OwnedStaticValue
				var result apkloader.DalvikEmulationResult
				var ok bool
				if target.IsStatic() {
					value, result, ok = apkloader.EvaluateOwnedStaticMethod(ctx, target, index.bundle.Resolver, index.bundle.Statics, arguments, config)
				} else {
					value, result, ok = apkloader.EvaluateOwnedStatelessMethod(ctx, target, index.bundle.Resolver, index.bundle.Statics, arguments, config)
				}
				steps += result.Steps
				if result.Status == apkloader.DalvikEmulationBudgetExhausted {
					index.staticAssetBudgeted = true
				}
				if ok && len(value.String) > staticXORAssetMaxBytes {
					index.staticAssetBudgeted = true
				}
				if ok && value.Kind == apkloader.StaticString && value.String != "" && len(value.String) <= staticXORAssetMaxBytes {
					if kind, _, _ := classifyStaticAssetPlaintext([]byte(value.String)); kind != "" {
						plain = []byte(value.String)
						cryptoLayer = fmt.Sprintf(" -> %s (actual consumer argument; bounded pure calculation, %d steps)", decoder, result.Steps)
					}
				}
			}
		}
		kind, accepted, layer := classifyStaticAssetPlaintext(plain)
		if kind == "" {
			return
		}
		workProof := fmt.Sprintf("%d steps", outcome.Steps)
		if outcome.NativeXORBytes > 0 {
			workProof += fmt.Sprintf("; proven native XOR: %d bytes charged at one step per byte; %d MIR instructions replaced", outcome.NativeXORBytes, outcome.ReplacedMIRSteps)
		}
		recovered = append(recovered, staticRecoveredAsset{
			Name: "assets/" + name, Source: source, Line: line, Loader: loader.descriptor,
			Decryptor: loader.helper.descriptor, Kind: kind, Data: accepted,
			Proof: fmt.Sprintf("AssetManager.open/read argument -> %s; concrete static string key; exact bounded pure evaluation (%s)%s%s%s", loader.helper.descriptor, workProof, cryptoLayer, layer, selection),
		})
	}
	loaderNames := make([]string, 0, len(loaders))
	for name := range loaders {
		loaderNames = append(loaderNames, name)
	}
	sort.Strings(loaderNames)
	for _, name := range loaderNames {
		loader := loaders[name]
		if loader.name != "" {
			recoverOne(loader, loader.name, loader.source, loader.line, "", "")
		}
	}
	for _, unit := range index.classes {
		if ctx.Err() != nil {
			break
		}
		candidate := false
		for _, descriptor := range loaderNames {
			if bytes.Contains(unit.ir, []byte(descriptor)) {
				candidate = true
				break
			}
		}
		if !candidate {
			continue
		}
		// Existing pure-call folding resolves obfuscated asset-name literals;
		// reparsing the detector view keeps the original DEX bytes untouched.
		view, _ := foldEmbeddedStringCalls(ctx, index, unit)
		reader := parser.NewSmaliParser(string(view))
		class, err := reader.Parse()
		if err != nil {
			continue
		}
		lines := reader.Lines()
		for mi := range class.Methods {
			method := &class.Methods[mi]
			if method.LineStart <= 0 || method.LineEnd > len(lines) {
				continue
			}
			method.Body = lines[method.LineStart-1 : method.LineEnd]
			for li, raw := range method.Body {
				call, ok := parseCryptoInvoke(embeddedFoldLine(raw))
				if !ok || !(strings.HasPrefix(call.opcode, "invoke-static") || strings.HasPrefix(call.opcode, "invoke-direct") || strings.HasPrefix(call.opcode, "invoke-virtual")) {
					continue
				}
				loader, ok := loaders[call.raw]
				if !ok || loader.nameWord < 0 || loader.nameWord >= len(call.registers) {
					continue
				}
				name, ok := staticXORStringBefore(ctx, index, method.Body, li, call.registers[loader.nameWord])
				decoder := ""
				if loader.returnsHelper {
					decoder = staticXORConsumerDecoder(index, method.Body, li)
				}
				if ok {
					recoverOne(loader, name, unit.path, method.LineStart+li, decoder, "")
				} else {
					prefix, suffix, matched := staticXORAssetNamePattern(ctx, index, method.Body, li, call.registers[loader.nameWord])
					if !matched {
						continue
					}
					var candidates []string
					for name := range assets {
						name = strings.TrimPrefix(name, "assets/")
						if staticXORAssetName(name) && len(name) > len(prefix)+len(suffix) && strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
							candidates = append(candidates, name)
						}
					}
					if len(candidates) > staticXORAssetMaxCount {
						index.staticAssetBudgeted = true
						continue
					}
					sort.Strings(candidates)
					for _, name := range candidates {
						selection := fmt.Sprintf("; asset candidate from actual StringBuilder expression %q + unresolved runtime string + %q; runtime filename selection unverified", prefix, suffix)
						recoverOne(loader, name, unit.path, method.LineStart+li, decoder, selection)
					}
				}
			}
		}
	}
	return recovered
}

func staticXORHelpers(index *embeddedCodeIndex) map[string]staticXORHelper {
	out := make(map[string]staticXORHelper)
	for _, unit := range index.classes {
		if unit.class == nil || unit.signaturesOnly {
			continue
		}
		for _, method := range unit.class.Methods {
			params := splitDexParams(method.Params)
			if !method.Access.IsStatic() || method.ReturnType != "[B" || len(params) != 2 || !(params[0] == "[B" && params[1] == "Ljava/lang/String;" || params[1] == "[B" && params[0] == "Ljava/lang/String;") {
				continue
			}
			body := strings.Join(method.Body, "\n")
			if !strings.Contains(body, "aget-byte") || !strings.Contains(body, "rem-int") || !strings.Contains(body, "xor-int") || !strings.Contains(body, "aput-byte") || !strings.Contains(body, "Ljava/lang/String;->getBytes(") {
				continue
			}
			helper := staticXORHelper{descriptor: method.FullSignature(staticXORClassDescriptor(unit.class.Name)), keyArg: 1}
			if params[0] == "Ljava/lang/String;" {
				helper.keyArg, helper.bytesArg = 0, 1
			}
			out[helper.descriptor] = helper
			if len(out) >= 16 {
				return out
			}
		}
	}
	return out
}

func staticXORLoaders(ctx context.Context, index *embeddedCodeIndex, helpers map[string]staticXORHelper) map[string]staticXORLoader {
	out := make(map[string]staticXORLoader)
	for _, unit := range index.classes {
		if unit.class == nil || unit.signaturesOnly {
			continue
		}
		for mi := range unit.class.Methods {
			method := &unit.class.Methods[mi]
			for li, raw := range method.Body {
				call, ok := parseCryptoInvoke(embeddedFoldLine(raw))
				if !ok || !strings.HasPrefix(call.opcode, "invoke-static") || len(call.registers) != 2 {
					continue
				}
				helper, ok := helpers[call.raw]
				if !ok {
					continue
				}
				key, ok := staticXORStringBefore(ctx, index, method.Body, li, call.registers[helper.keyArg])
				if !ok || key == "" || len(key) > 4096 {
					continue
				}
				// Tie the exact byte-array argument to an InputStream.read, and
				// its receiver to the result of AssetManager.open in this method.
				stream := ""
				readLine := -1
				for j := li - 1; j >= 0; j-- {
					read, valid := parseCryptoInvoke(embeddedFoldLine(method.Body[j]))
					if valid && read.raw == "Ljava/io/InputStream;->read([B)I" && len(read.registers) == 2 && read.registers[1] == call.registers[helper.bytesArg] {
						stream = read.registers[0]
						readLine = j
						break
					}
				}
				if stream == "" || staticXORArrayEscapedBeforeRead(method.Body, readLine, call.registers[helper.bytesArg]) || !staticXORFullAssetBuffer(method.Body, readLine, call.registers[helper.bytesArg], stream) || !staticXORReadArgumentUnchanged(method.Body, readLine+1, li, call.registers[helper.bytesArg]) {
					continue
				}
				for j := 0; j < readLine; j++ {
					open, valid := parseCryptoInvoke(embeddedFoldLine(method.Body[j]))
					if !valid || open.raw != "Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;" || len(open.registers) != 2 {
						continue
					}
					next := staticXORNextInstruction(method.Body, j+1)
					if next < 0 || strings.TrimSpace(method.Body[next]) != "move-result-object "+stream {
						continue
					}
					if !staticXORRegisterDefinitionReaches(method.Body, next, readLine, stream) || !staticXORFreshAssetStream(method.Body, next, readLine, stream) {
						continue
					}
					loader := staticXORLoader{descriptor: method.FullSignature(staticXORClassDescriptor(unit.class.Name)), nameWord: -1, key: key, helper: helper, source: unit.path, line: method.LineStart + j, returnsHelper: staticXORLoaderReturnsHelper(index, method.Body, li)}
					loader.name, _ = staticXORStringBefore(ctx, index, method.Body, j, open.registers[1])
					if loader.name == "" {
						loader.nameWord = staticXORParameterBefore(method, j, open.registers[1])
					}
					if loader.nameWord >= 0 || loader.name != "" {
						out[loader.descriptor] = loader
					}
				}
			}
		}
	}
	return out
}

// Resolve the value supplied to open, rather than assuming a parameter still
// occupies its original register after an assignment. Aliases are followed only
// through the same straight-line prefix; unknown writes and joins abstain.
func staticXORParameterBefore(method *types.SmaliMethod, before int, register string) int {
	for i := before - 1; i >= 0; i-- {
		line := embeddedFoldLine(method.Body[i])
		if strings.HasPrefix(line, ":") && !staticXORTryBoundary(method.Body, i) || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.Contains(line, "switch") {
			return -1
		}
		parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
		if staticXORWrittenRegister(line) != register {
			continue
		}
		if len(parts) == 3 && strings.HasPrefix(parts[0], "move-object") {
			register = parts[2]
			continue
		}
		return -1
	}
	return staticXORParameterWord(method, register)
}

func staticXORWrittenRegister(line string) string {
	parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
	if len(parts) < 2 || strings.HasPrefix(line, ".") || strings.HasPrefix(line, ":") || strings.HasPrefix(line, "invoke-") || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.HasPrefix(line, "return") || strings.HasPrefix(line, "aput") || strings.HasPrefix(line, "iput") || strings.HasPrefix(line, "sput") || strings.Contains(parts[0], "switch") {
		return ""
	}
	return parts[1]
}

func staticXORArrayEscapedBeforeRead(body []string, before int, register string) bool {
	for i := before - 1; i >= 0 && before-i <= 64; i-- {
		line := embeddedFoldLine(body[i])
		parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
		if len(parts) >= 2 && (strings.HasPrefix(parts[0], "sput-object") || strings.HasPrefix(parts[0], "iput-object")) && parts[1] == register || len(parts) == 3 && strings.HasPrefix(parts[0], "move-object") && parts[2] == register {
			return true
		}
		if staticXORWrittenRegister(line) == register {
			return len(parts) != 4 || parts[0] != "new-array" || parts[3] != "[B"
		}
		if strings.HasPrefix(line, ":") && !staticXORTryBoundary(body, i) || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") {
			return true
		}
	}
	return true
}

// The evaluator supplies the complete archived asset to the helper. Only a
// buffer sized from available() on this exact asset stream supports that input;
// a fixed, truncated or enlarged buffer would produce different helper bytes.
func staticXORFullAssetBuffer(body []string, before int, register, stream string) bool {
	allocation := -1
	for i := before - 1; i >= 0 && before-i <= 64; i-- {
		line := embeddedFoldLine(body[i])
		if staticXORWrittenRegister(line) != register {
			continue
		}
		parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
		if len(parts) != 4 || parts[0] != "new-array" || parts[3] != "[B" {
			return false
		}
		allocation, register = i, parts[2]
		break
	}
	if allocation < 0 {
		return false
	}
	for i := allocation - 1; i >= 0 && allocation-i <= 64; i-- {
		line := embeddedFoldLine(body[i])
		if strings.HasPrefix(line, ":") && !staticXORTryBoundary(body, i) || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.Contains(line, "switch") || staticXORWritesWideHigh(line, register) {
			return false
		}
		if staticXORWrittenRegister(line) != register {
			continue
		}
		parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
		if len(parts) == 3 && (parts[0] == "move" || parts[0] == "move/from16" || parts[0] == "move/16") {
			register = parts[2]
			continue
		}
		if len(parts) != 2 || parts[0] != "move-result" {
			return false
		}
		j := i - 1
		for j >= 0 && (embeddedFoldLine(body[j]) == "" || strings.HasPrefix(embeddedFoldLine(body[j]), ".") || staticXORTryBoundary(body, j)) {
			j--
		}
		if j < 0 {
			return false
		}
		call, ok := parseCryptoInvoke(embeddedFoldLine(body[j]))
		return ok && call.raw == "Ljava/io/InputStream;->available()I" && len(call.registers) == 1 && call.registers[0] == stream && staticXORRegisterDefinitionReaches(body, j, before, stream)
	}
	return false
}

// A preceding read/skip or an escaped stream can change its position. Walk
// predecessor paths so unrelated later textual blocks do not taint a fresh
// stream, while every path reaching this read still has to reach the open.
func staticXORFreshAssetStream(body []string, definition, use int, register string) bool {
	return staticXORDefinitionReaches(body, definition, use, register, func(line string) bool {
		if call, ok := parseCryptoInvoke(line); ok {
			for _, argument := range call.registers {
				if argument == register {
					return call.raw == "Ljava/io/InputStream;->available()I" && len(call.registers) == 1
				}
			}
		}
		parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
		if len(parts) == 3 && strings.HasPrefix(parts[0], "move-object") && parts[2] == register || len(parts) >= 2 && (strings.HasPrefix(parts[0], "iput-object") || strings.HasPrefix(parts[0], "sput-object")) && parts[1] == register {
			return false
		}
		return true
	})
}

func staticXORRegisterDefinitionReaches(body []string, definition, use int, register string) bool {
	return staticXORDefinitionReaches(body, definition, use, register, nil)
}

func staticXORDefinitionReaches(body []string, definition, use int, register string, accepts func(string) bool) bool {
	graph := cfg.NewCFGBuilderWithOptions(cfg.BuildOptions{DetectUnreachable: true}).Build(cfg.BuildInputFromLines("", "asset_loader", "", body))
	type state struct {
		node  *cfg.CFGNode
		limit int
	}
	var queue []state
	for _, node := range graph.Nodes {
		for i, instruction := range node.Instructions {
			if instruction.Line == use+1 {
				queue = append(queue, state{node, i})
			}
		}
	}
	if len(queue) != 1 {
		return false
	}
	seen := make(map[[2]int]bool)
	reached := false
	for len(queue) > 0 {
		current := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		key := [2]int{current.node.ID, current.limit}
		if seen[key] {
			continue
		}
		seen[key] = true
		found := false
		for i := current.limit - 1; i >= 0; i-- {
			instruction := current.node.Instructions[i]
			if instruction.Line == definition+1 {
				reached, found = true, true
				break
			}
			line := embeddedFoldLine(body[instruction.Line-1])
			if staticXORWrittenRegister(line) == register || staticXORWritesWideHigh(line, register) || accepts != nil && !accepts(line) {
				return false
			}
		}
		if found {
			continue
		}
		if len(current.node.Predecessors) == 0 {
			return false
		}
		for _, previous := range current.node.Predecessors {
			if !previous.IsUnreachable {
				queue = append(queue, state{previous, len(previous.Instructions)})
			}
		}
	}
	return reached
}

// Enumerate existing assets only when the actual argument expression proves a
// literal prefix/suffix around one unresolved runtime string. This inventories
// possible inputs to the verified decoder, without selecting a runtime asset.
func staticXORAssetNamePattern(ctx context.Context, index *embeddedCodeIndex, body []string, before int, register string) (string, string, bool) {
	result := -1
	for i := before - 1; i >= 0 && before-i <= 12; i-- {
		line := embeddedFoldLine(body[i])
		if staticXORWrittenRegister(line) == register {
			if line != "move-result-object "+register {
				return "", "", false
			}
			result = i
			break
		}
		if strings.HasPrefix(line, ":") || strings.HasPrefix(line, "goto") || strings.HasPrefix(line, "if-") {
			return "", "", false
		}
	}
	if result < 0 {
		return "", "", false
	}
	callLine := result - 1
	for callLine >= 0 && strings.HasPrefix(embeddedFoldLine(body[callLine]), ".") {
		callLine--
	}
	if callLine < 0 {
		return "", "", false
	}
	call, ok := parseCryptoInvoke(embeddedFoldLine(body[callLine]))
	if !ok || call.raw != "Ljava/lang/StringBuilder;->toString()Ljava/lang/String;" || len(call.registers) != 1 {
		return "", "", false
	}
	builder := call.registers[0]
	type part struct {
		text  string
		known bool
	}
	var parts []part
	initialized := false
	for i := callLine - 1; i >= 0 && callLine-i <= 64; i-- {
		line := embeddedFoldLine(body[i])
		if line == "" || strings.HasPrefix(line, ".") || line == "nop" {
			continue
		}
		if strings.HasPrefix(line, ":") || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.Contains(line, "switch") {
			return "", "", false
		}
		if call, ok := parseCryptoInvoke(line); ok {
			if len(call.registers) == 2 && call.registers[0] == builder && call.raw == "Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;" && !initialized {
				text, known := staticXORStringBefore(ctx, index, body, i, call.registers[1])
				parts = append(parts, part{text, known})
				continue
			}
			if len(call.registers) == 1 && call.registers[0] == builder && call.raw == "Ljava/lang/StringBuilder;-><init>()V" && !initialized {
				initialized = true
				continue
			}
			for _, argument := range call.registers {
				if argument == builder {
					return "", "", false
				}
			}
		}
		fields := strings.Fields(strings.ReplaceAll(line, ",", ""))
		if staticXORWrittenRegister(line) == builder {
			if !initialized || len(fields) != 3 || fields[0] != "new-instance" || fields[2] != "Ljava/lang/StringBuilder;" {
				return "", "", false
			}
			prefix, suffix, unknown := "", "", 0
			for j := len(parts) - 1; j >= 0; j-- {
				if !parts[j].known {
					unknown++
				} else if unknown == 0 {
					prefix += parts[j].text
				} else {
					suffix += parts[j].text
				}
			}
			return prefix, suffix, unknown == 1 && len(prefix)+len(suffix) >= 3 && len(prefix)+len(suffix) <= 1024
		}
		if len(fields) >= 2 && (strings.HasPrefix(fields[0], "sput-object") || strings.HasPrefix(fields[0], "iput-object")) && fields[1] == builder || len(fields) == 3 && strings.HasPrefix(fields[0], "move-object") && fields[2] == builder {
			return "", "", false
		}
	}
	return "", "", false
}

func staticXORReadArgumentUnchanged(body []string, start, end int, register string) bool {
	aliases := map[string]bool{register: true}
	for i := start; i < end; i++ {
		line := embeddedFoldLine(body[i])
		parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
		if len(parts) == 3 && strings.HasPrefix(parts[0], "move-object") {
			if parts[1] == register {
				return false
			}
			aliases[parts[1]] = aliases[parts[2]]
			continue
		}
		if call, ok := parseCryptoInvoke(line); ok {
			for _, argument := range call.registers {
				if aliases[argument] {
					return false
				}
			}
		}
		if len(parts) >= 3 && strings.HasPrefix(parts[0], "aput") && aliases[parts[2]] {
			return false
		}
		if len(parts) >= 2 && strings.HasPrefix(parts[0], "fill-array-data") && aliases[parts[1]] {
			return false
		}
		if len(parts) >= 2 && (strings.HasPrefix(parts[0], "iput-object") || strings.HasPrefix(parts[0], "sput-object")) && aliases[parts[1]] {
			return false
		}
		written := staticXORWrittenRegister(line)
		if written == register {
			return false
		}
		delete(aliases, written)
	}
	return true
}

// Walk a single straight-line definition backwards. Branches and unknown writes
// stop resolution; a known static field or pure no-argument getter is concrete.
func staticXORStringBefore(ctx context.Context, index *embeddedCodeIndex, body []string, before int, register string) (string, bool) {
	for i := before - 1; i >= 0 && before-i <= 64; i-- {
		line := embeddedFoldLine(body[i])
		if strings.HasPrefix(line, ":") || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.Contains(line, "switch") {
			return "", false
		}
		parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
		if len(parts) < 2 || strings.HasPrefix(line, ".") || strings.HasPrefix(line, "invoke-") || parts[1] != register {
			continue
		}
		if reg, text, ok := parseConstStringLine(line); ok && reg == register {
			return text, len(text) <= staticXORAssetMaxBytes
		}
		if len(parts) == 3 && strings.HasPrefix(parts[0], "move-object") {
			register = parts[2]
			continue
		}
		if len(parts) == 3 && parts[0] == "sget-object" {
			value, ok := index.bundle.Statics.Resolve(parts[2])
			return value.String, ok && value.Kind == apkloader.StaticString
		}
		if parts[0] == "move-result-object" {
			j := i - 1
			for j >= 0 && strings.HasPrefix(strings.TrimSpace(body[j]), ".") {
				j--
			}
			if j < 0 {
				return "", false
			}
			call, ok := parseCryptoInvoke(embeddedFoldLine(body[j]))
			if !ok || !strings.HasPrefix(call.opcode, "invoke-static") {
				return "", false
			}
			method, ok := index.bundle.Resolver.Resolve(call.raw)
			if !ok || method.ReturnType != "Ljava/lang/String;" || len(method.Parameters) != len(call.registers) || len(method.Parameters) > 4 {
				return "", false
			}
			arguments := make([]apkloader.OwnedStaticValue, len(method.Parameters))
			for ai, parameter := range method.Parameters {
				// Asset-name helpers commonly consume two complete byte-array
				// literals. Their length constant may dominate several blocks,
				// outside the ordinary straight-line string fold window.
				if parameter != "[B" {
					return "", false
				}
				arguments[ai], ok = staticXORByteArrayBefore(body, j, call.registers[ai])
				if !ok {
					return "", false
				}
			}
			value, _, ok := apkloader.EvaluateOwnedStaticMethod(ctx, method, index.bundle.Resolver, index.bundle.Statics, arguments, embeddedPureConfig())
			return value.String, ok && value.Kind == apkloader.StaticString
		}
		return "", false
	}
	return "", false
}

func staticXORByteArrayBefore(body []string, before int, register string) (apkloader.OwnedStaticValue, bool) {
	unknown := apkloader.OwnedStaticValue{}
	var data []byte
	for i := before - 1; i >= 0 && before-i <= 64; i-- {
		line := embeddedFoldLine(body[i])
		if strings.HasPrefix(line, ":") && !staticXORTryBoundary(body, i) || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.Contains(line, "switch") {
			return unknown, false
		}
		parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
		if len(parts) == 3 && parts[0] == "fill-array-data" && parts[1] == register {
			if data != nil {
				return unknown, false
			}
			data = embeddedMethodArrays(&types.SmaliMethod{Body: body})[parts[2]].bytes()
			continue
		}
		if len(parts) == 3 && strings.HasPrefix(parts[0], "move-object") && parts[2] == register || len(parts) >= 3 && strings.HasPrefix(parts[0], "aput") && parts[2] == register {
			return unknown, false
		}
		if len(parts) >= 2 && (strings.HasPrefix(parts[0], "sput-object") || strings.HasPrefix(parts[0], "iput-object")) && parts[1] == register {
			return unknown, false
		}
		if call, ok := parseCryptoInvoke(line); ok {
			for _, argument := range call.registers {
				if argument == register {
					return unknown, false
				}
			}
		}
		if staticXORWrittenRegister(line) != register {
			continue
		}
		if len(parts) != 4 || parts[0] != "new-array" || parts[3] != "[B" || data == nil {
			return unknown, false
		}
		size, ok := staticXORDominatingArraySize(body, i, parts[2])
		if !ok || size != len(data) || size > 4096 {
			return unknown, false
		}
		array := apkloader.OwnedStaticValue{Kind: apkloader.StaticArray, TypeName: "[B", Elements: make([]apkloader.OwnedStaticValue, size)}
		for j, value := range data {
			array.Elements[j] = apkloader.OwnedStaticValue{Kind: apkloader.StaticIntegral, TypeName: "B", Int64: int64(int8(value))}
		}
		return array, true
	}
	return unknown, false
}

// A unique constant definition is useful across labels only when it dominates
// the allocation, including exception edges. A different possible assignment,
// or a path that skips the definition, cannot lend an array length.
func staticXORDominatingArraySize(body []string, use int, register string) (int, bool) {
	for i := use - 1; i >= 0 && use-i <= 64; i-- {
		line := embeddedFoldLine(body[i])
		if strings.HasPrefix(line, ":") && !staticXORTryBoundary(body, i) || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.Contains(line, "switch") {
			break
		}
		if staticXORWritesWideHigh(line, register) {
			return 0, false
		}
		if staticXORWrittenRegister(line) != register {
			continue
		}
		return staticXORArraySizeLiteral(line)
	}
	definition, value := -1, 0
	for i, raw := range body {
		line := embeddedFoldLine(raw)
		written := staticXORWrittenRegister(line)
		if staticXORWritesWideHigh(line, register) {
			return 0, false
		}
		if written != register {
			continue
		}
		if definition >= 0 {
			return 0, false
		}
		number, ok := staticXORArraySizeLiteral(line)
		if !ok {
			return 0, false
		}
		definition, value = i, number
	}
	if definition < 0 || definition >= use {
		return 0, false
	}
	graph := cfg.NewCFGBuilderWithOptions(cfg.BuildOptions{DetectUnreachable: true}).Build(cfg.BuildInputFromLines("", "asset_name", "", body))
	var defined, used *cfg.CFGNode
	for _, node := range graph.Nodes {
		for _, instruction := range node.Instructions {
			if instruction.Line == definition+1 {
				defined = node
			}
			if instruction.Line == use+1 {
				used = node
			}
		}
	}
	if defined == nil || used == nil || defined.IsUnreachable || used.IsUnreachable {
		return 0, false
	}
	dominators := cfg.NewDominatorAnalyzer(graph)
	dominators.ComputeDominators()
	return value, dominators.Dominates(defined, used)
}

func staticXORWritesWideHigh(line, register string) bool {
	parts := strings.Fields(line)
	written := staticXORWrittenRegister(line)
	if len(parts) == 0 || !strings.Contains(parts[0], "wide") || len(written) < 2 || len(register) < 2 || written[0] != register[0] {
		return false
	}
	left, le := strconv.Atoi(written[1:])
	right, re := strconv.Atoi(register[1:])
	return le == nil && re == nil && left+1 == right
}

func staticXORArraySizeLiteral(line string) (int, bool) {
	parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
	if len(parts) != 3 || !(parts[0] == "const" || parts[0] == "const/4" || parts[0] == "const/16") {
		return 0, false
	}
	number, err := strconv.ParseInt(parts[2], 0, 32)
	return int(number), err == nil && number >= 0 && number <= 4096
}

func staticXORNextInstruction(body []string, start int) int {
	for i := start; i < len(body); i++ {
		line := embeddedFoldLine(body[i])
		if line == "" || strings.HasPrefix(line, ".") || staticXORTryBoundary(body, i) {
			continue
		}
		return i
	}
	return -1
}

func staticXORTryBoundary(body []string, line int) bool {
	label := embeddedFoldLine(body[line])
	if !strings.HasPrefix(label, ":try_start_") && !strings.HasPrefix(label, ":try_end_") {
		return false
	}
	for i, raw := range body {
		if i == line {
			continue
		}
		candidate := embeddedFoldLine(raw)
		if strings.Contains(candidate, label) && !strings.HasPrefix(candidate, ".catch") {
			return false
		}
	}
	return true
}

// Follow the actual loader result through a straight-line consumer. A crypto
// method elsewhere in the app is insufficient: its string argument must be this
// exact result. Unresolved branches/joins and overwritten registers abstain.
func staticXORConsumerDecoder(index *embeddedCodeIndex, body []string, callLine int) string {
	start := staticXORNextInstruction(body, callLine+1)
	if start < 0 {
		return ""
	}
	parts := strings.Fields(embeddedFoldLine(body[start]))
	if len(parts) != 2 || parts[0] != "move-result-object" {
		return ""
	}
	aliases := map[string]bool{parts[1]: true}
	for i := start + 1; i < len(body) && i-start <= 40; i++ {
		line := embeddedFoldLine(body[i])
		if line == "" || strings.HasPrefix(line, ".") || line == "nop" || staticXORTryBoundary(body, i) {
			continue
		}
		if strings.HasPrefix(line, ":") || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.Contains(line, "switch") || strings.HasPrefix(line, "return") {
			return ""
		}
		parts = strings.Fields(strings.ReplaceAll(line, ",", ""))
		if len(parts) == 3 && strings.HasPrefix(parts[0], "move-object") {
			aliases[parts[1]] = aliases[parts[2]]
			continue
		}
		if call, ok := parseCryptoInvoke(line); ok {
			method, found := index.bundle.Resolver.Resolve(call.raw)
			if found && len(method.Parameters) == 1 && method.Parameters[0] == "Ljava/lang/String;" && method.ReturnType == "Ljava/lang/String;" {
				arg := 0
				if !method.IsStatic() {
					arg = 1
				}
				if len(call.registers) == arg+1 && aliases[call.registers[arg]] && staticXORCryptoClosure(index, method, 0, make(map[string]bool)) {
					return method.Descriptor()
				}
			}
			for _, reg := range call.registers {
				if aliases[reg] {
					return ""
				}
			}
			continue
		}
		if len(parts) >= 2 {
			delete(aliases, parts[1])
		}
		for name := range aliases {
			if staticXORWritesWideHigh(line, name) {
				delete(aliases, name)
			}
		}
	}
	return ""
}

// A consumer receives the loader's return value, which may differ from the XOR
// helper's result. Prove the unchanged UTF-8 conversion and every normal return
// reachable after it before supplying that result to a second decoder.
func staticXORLoaderReturnsHelper(index *embeddedCodeIndex, body []string, callLine int) bool {
	start := staticXORNextInstruction(body, callLine+1)
	if start < 0 {
		return false
	}
	parts := strings.Fields(embeddedFoldLine(body[start]))
	if len(parts) != 2 || parts[0] != "move-result-object" {
		return false
	}
	aliases := map[string]bool{parts[1]: true}
	for i := start + 1; i < len(body) && i-start <= 24; i++ {
		line := embeddedFoldLine(body[i])
		if line == "" || strings.HasPrefix(line, ".") || line == "nop" || staticXORTryBoundary(body, i) {
			continue
		}
		if strings.HasPrefix(line, ":") || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.Contains(line, "switch") || strings.HasPrefix(line, "return") {
			return false
		}
		parts = strings.Fields(strings.ReplaceAll(line, ",", ""))
		if len(parts) == 3 && strings.HasPrefix(parts[0], "move-object") {
			aliases[parts[1]] = aliases[parts[2]]
			continue
		}
		if len(parts) >= 3 && strings.HasPrefix(parts[0], "aput") && aliases[parts[2]] || len(parts) >= 2 && (parts[0] == "fill-array-data" || strings.HasPrefix(parts[0], "iput-object") || strings.HasPrefix(parts[0], "sput-object")) && aliases[parts[1]] {
			return false
		}
		if call, ok := parseCryptoInvoke(line); ok {
			utf8Constructor := call.raw == "Ljava/lang/String;-><init>([B)V" && len(call.registers) == 2
			if (call.raw == "Ljava/lang/String;-><init>([BLjava/nio/charset/Charset;)V" || call.raw == "Ljava/lang/String;-><init>([BLjava/lang/String;)V") && len(call.registers) == 3 {
				utf8Constructor = staticXORUTF8Before(index, body, i, call.registers[2])
			}
			if utf8Constructor && aliases[call.registers[1]] {
				return staticXORUnchangedStringReturns(body, i, call.registers[0])
			}
			for _, register := range call.registers {
				if aliases[register] {
					return false
				}
			}
		}
		delete(aliases, staticXORWrittenRegister(line))
		for name := range aliases {
			if staticXORWritesWideHigh(line, name) {
				delete(aliases, name)
			}
		}
	}
	return false
}

func staticXORUTF8Before(index *embeddedCodeIndex, body []string, before int, register string) bool {
	for i := before - 1; i >= 0 && before-i <= 16; i-- {
		line := embeddedFoldLine(body[i])
		if strings.HasPrefix(line, ":") && !staticXORTryBoundary(body, i) || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") {
			return false
		}
		if staticXORWritesWideHigh(line, register) {
			return false
		}
		if staticXORWrittenRegister(line) != register {
			continue
		}
		if _, text, ok := parseConstStringLine(line); ok {
			return strings.EqualFold(text, "UTF-8")
		}
		parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
		if len(parts) == 3 && strings.HasPrefix(parts[0], "move-object") {
			register = parts[2]
			continue
		}
		return len(parts) == 3 && parts[0] == "sget-object" && parts[2] == "Ljava/nio/charset/StandardCharsets;->UTF_8:Ljava/nio/charset/Charset;"
	}
	return false
}

func staticXORUnchangedStringReturns(body []string, definition int, register string) bool {
	graph := cfg.NewCFGBuilderWithOptions(cfg.BuildOptions{DetectUnreachable: true}).Build(cfg.BuildInputFromLines("", "asset_return", "", body))
	type state struct {
		node    *cfg.CFGNode
		at      int
		aliases map[string]bool
	}
	var queue []state
	for _, node := range graph.Nodes {
		for i, instruction := range node.Instructions {
			if instruction.Line == definition+1 {
				queue = append(queue, state{node, i + 1, map[string]bool{register: true}})
			}
		}
	}
	if len(queue) != 1 {
		return false
	}
	seen, returned := make(map[string]bool), false
	for len(queue) > 0 && len(seen) < 4096 {
		current := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		var names []string
		for name, known := range current.aliases {
			if known {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		key := fmt.Sprintf("%d/%d/%s", current.node.ID, current.at, strings.Join(names, ","))
		if seen[key] {
			continue
		}
		seen[key] = true
		terminated := false
		for _, instruction := range current.node.Instructions[current.at:] {
			line := embeddedFoldLine(body[instruction.Line-1])
			parts := strings.Fields(strings.ReplaceAll(line, ",", ""))
			if len(parts) == 0 {
				continue
			}
			if parts[0] == "return-object" {
				if len(parts) != 2 || !current.aliases[parts[1]] {
					return false
				}
				returned, terminated = true, true
				break
			}
			if strings.HasPrefix(parts[0], "return") {
				return false
			}
			if parts[0] == "throw" {
				terminated = true
				break
			}
			if len(parts) == 3 && strings.HasPrefix(parts[0], "move-object") {
				current.aliases[parts[1]] = current.aliases[parts[2]]
				continue
			}
			if call, ok := parseCryptoInvoke(line); ok {
				for _, argument := range call.registers {
					if current.aliases[argument] {
						return false
					}
				}
			}
			delete(current.aliases, staticXORWrittenRegister(line))
			for name := range current.aliases {
				if staticXORWritesWideHigh(line, name) {
					delete(current.aliases, name)
				}
			}
		}
		if terminated {
			continue
		}
		for _, edge := range graph.Edges {
			if edge.From != current.node || edge.Type == cfg.EdgeException {
				continue
			}
			aliases := make(map[string]bool, len(current.aliases))
			for name, known := range current.aliases {
				aliases[name] = known
			}
			queue = append(queue, state{edge.To, 0, aliases})
		}
	}
	return returned && len(queue) == 0
}

func staticXORCryptoClosure(index *embeddedCodeIndex, method apkloader.OwnedDEXMethod, depth int, seen map[string]bool) bool {
	if depth > 5 || seen[method.Descriptor()] {
		return false
	}
	seen[method.Descriptor()] = true
	for _, reference := range method.References.Methods {
		if reference.ClassName == "Ljavax/crypto/Cipher;" && reference.MethodName == "doFinal" {
			return true
		}
		if callee, ok := index.bundle.Resolver.Resolve(reference.Descriptor()); ok && staticXORCryptoClosure(index, callee, depth+1, seen) {
			return true
		}
	}
	return false
}

func staticXORParameterWord(method *types.SmaliMethod, register string) int {
	params := splitDexParams(method.Params)
	words := 0
	if !method.Access.IsStatic() {
		words++
	}
	for _, parameter := range params {
		words++
		if parameter == "J" || parameter == "D" {
			words++
		}
	}
	n, err := strconv.Atoi(strings.TrimLeft(register, "vp"))
	if err != nil || len(register) < 2 {
		return -1
	}
	if register[0] == 'v' {
		if method.Registers > 0 {
			n -= method.Registers - words
		} else {
			n -= method.Locals
		}
	}
	word := 0
	if !method.Access.IsStatic() {
		word++
	}
	for _, parameter := range params {
		if word == n && parameter == "Ljava/lang/String;" {
			return word
		}
		word++
		if parameter == "J" || parameter == "D" {
			word++
		}
	}
	return -1
}

func staticXORClassDescriptor(name string) string {
	if strings.HasPrefix(name, "L") && strings.HasSuffix(name, ";") {
		return name
	}
	return "L" + strings.ReplaceAll(name, ".", "/") + ";"
}

func staticXORAssetName(name string) bool {
	return name != "" && len(name) <= 1024 && !strings.ContainsAny(name, "\\:\x00") && !strings.HasPrefix(name, "/") && path.Clean(name) == name && name != ".." && !strings.HasPrefix(name, "../")
}

func classifyStaticAssetPlaintext(plain []byte) (kind string, data []byte, layer string) {
	if len(plain) < 4 || len(plain) > staticXORAssetMaxBytes || !utf8.Valid(plain) {
		return "", nil, ""
	}
	for _, character := range string(plain) {
		if unicode.IsControl(character) && character != '\n' && character != '\r' && character != '\t' {
			return "", nil, ""
		}
	}
	text := strings.TrimSpace(string(plain))
	lower := strings.ToLower(text)
	if strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html") || strings.Contains(lower, "<body") && strings.Contains(lower, "</") {
		return "html", plain, "; validated UTF-8 HTML"
	}
	if json.Valid([]byte(text)) && (strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[")) {
		return "json", plain, "; validated JSON"
	}
	if len(text) >= 16 {
		compact := strings.Join(strings.Fields(text), "")
		decoded, err := base64.StdEncoding.Strict().DecodeString(compact)
		if err == nil && len(decoded) > 0 {
			if bytes.HasPrefix(decoded, []byte("\x89PNG\r\n\x1a\n")) {
				if config, err := png.DecodeConfig(bytes.NewReader(decoded)); err == nil && config.Width > 0 && config.Height > 0 && config.Width <= 8192 && config.Height <= 8192 {
					return "png", decoded, fmt.Sprintf("; Base64 -> PNG %dx%d", config.Width, config.Height)
				}
				return "", nil, ""
			}
			decodedText := strings.TrimSpace(string(decoded))
			decodedLower := strings.ToLower(decodedText)
			if utf8.Valid(decoded) && (strings.HasPrefix(decodedLower, "<!doctype html") || strings.HasPrefix(decodedLower, "<html") || strings.Contains(decodedLower, "<body") && strings.Contains(decodedLower, "</")) {
				return "html", decoded, "; Base64 -> validated UTF-8 HTML"
			}
			if utf8.Valid(decoded) && json.Valid(decoded) && (strings.HasPrefix(decodedText, "{") || strings.HasPrefix(decodedText, "[")) {
				return "json", decoded, "; Base64 -> validated JSON"
			}
			return "base64", plain, "; validated Base64 (inner content remains opaque)"
		}
	}
	letters := 0
	for _, character := range text {
		if unicode.IsLetter(character) {
			letters++
		}
	}
	if letters < 4 || letters*5 < utf8.RuneCountInString(text) {
		return "", nil, ""
	}
	return "text", plain, "; validated UTF-8 text"
}
