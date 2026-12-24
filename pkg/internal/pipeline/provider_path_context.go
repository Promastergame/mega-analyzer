package pipeline

import (
	"regexp"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/cfg"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

type providerPathClass struct {
	file  string
	class *types.SmaliClass
}

// R8 may rename both FileProvider and its PathStrategy. A name-independent
// downgrade needs the resolved helper's validation and the caller's use of its
// result; an arbitrary Uri -> File delegation does not establish a guard.
func (p *Pipeline) normalizeValidatedProviderDelegation() {
	files := make(map[string]*types.FileAnalysis, len(p.androidCodeIndex)+len(p.result.Files))
	for path, file := range p.androidCodeIndex {
		files[path] = file
	}
	for path, file := range p.result.Files {
		files[path] = file
	}
	owners := recoveredManifestOwners(p.result)
	classes := map[string][]providerPathClass{}
	key := func(scope, class string) string { return scope + "\x00" + serviceClassDescriptor(class) }
	for path, file := range files {
		if file != nil && file.SmaliClass != nil {
			scope := manifestReachabilityScope(canonicalArtifactPath(p.result.TargetDir, path), file, owners)
			k := key(scope, file.SmaliClass.Name)
			classes[k] = append(classes[k], providerPathClass{path, file.SmaliClass})
		}
	}
	for path, file := range p.result.Files {
		if file == nil || file.SmaliClass == nil {
			continue
		}
		scope := manifestReachabilityScope(canonicalArtifactPath(p.result.TargetDir, path), file, owners)
		resolve := func(call cryptoInvoke) *types.SmaliMethod {
			resolved := classes[key(scope, call.classDesc)]
			if len(resolved) == 1 {
				for j := range resolved[0].class.Methods {
					method := &resolved[0].class.Methods[j]
					if call.raw == "L"+serviceClassDescriptor(resolved[0].class.Name)+";->"+method.Name+"("+method.Params+")"+method.ReturnType {
						return method
					}
				}
			}
			return nil
		}
		boundariesFor := func(class *types.SmaliClass) map[string]bool {
			boundaries := map[string]bool{}
			for n := range class.Methods {
				candidate := &class.Methods[n]
				if providerBoundaryHelper(candidate, resolve) {
					boundaries["L"+serviceClassDescriptor(class.Name)+";->"+candidate.Name+"("+candidate.Params+")"+candidate.ReturnType] = true
				}
			}
			return boundaries
		}
		for i := range file.Matches {
			match := &file.Matches[i]
			if match.EvidenceType != "smali_provider_entrypoint" {
				continue
			}
			for j := range file.SmaliClass.Methods {
				method := &file.SmaliClass.Methods[j]
				if method.Name != match.MethodName || method.LineStart != match.Line {
					continue
				}
				if direct := providerDirectCanonicalFileMethod(method); direct != nil &&
					providerCanonicalRootGuardWithBoundaries(direct, boundariesFor(file.SmaliClass)) && !providerCanonicalRootGuard(direct) {
					match.Severity, match.Score, match.IsCritical = types.SeverityInfo, 0, false
					match.Context = "Provider file access canonicalizes the opened file, checks its root path with a path-separator boundary and throws on failure."
					match.Pattern, match.EvidenceType = "provider direct canonical-path validation", "smali_method_validation"
					match.Metadata = map[string]string{"rule_id": "android.provider.validated_direct_path", "finding_kind": "inventory"}
					match.Evidence = append(match.Evidence, finding.NewEvidence("provider_path_guard", "Canonical-file root boundary check controls the file passed to ParcelFileDescriptor.open", method.FullSignature(file.SmaliClass.Name),
						finding.Location{File: path, Line: method.LineStart, Class: file.SmaliClass.Name, Method: method.Name}))
					match.Explanation = &finding.Explanation{Status: "observation", Summary: match.Context,
						Limitations: []string{"Static validation does not establish correct root configuration or the scope of URI grants."}}
					continue
				}
				call, ok := providerDelegatedFileCall(method)
				if !ok {
					continue
				}
				targets := classes[key(scope, call.Class)]
				if len(targets) != 1 {
					continue
				}
				if call.Type == types.InvokeInterface || targets[0].class.IsInterface() {
					iface := serviceClassDescriptor(call.Class)
					targets = nil
					for candidateKey, candidates := range classes {
						if !strings.HasPrefix(candidateKey, scope+"\x00") || len(candidates) != 1 || candidates[0].class.IsAbstract() || candidates[0].class.IsInterface() {
							continue
						}
						for _, implemented := range candidates[0].class.Interfaces {
							if serviceClassDescriptor(implemented) == iface {
								targets = append(targets, candidates[0])
							}
						}
					}
				}
				validated := len(targets) > 0
				boundaryValidated := true
				var evidence []finding.Evidence
				for _, target := range targets {
					guarded := false
					boundaries := boundariesFor(target.class)
					for n := range target.class.Methods {
						helper := &target.class.Methods[n]
						if helper.Name == call.Method && helper.Params == call.Params && helper.ReturnType == call.ReturnType && providerCanonicalRootGuardWithBoundaries(helper, boundaries) {
							guarded = true
							boundaryValidated = boundaryValidated && !providerCanonicalRootGuard(helper)
							evidence = append(evidence, finding.NewEvidence("provider_path_helper", "Resolved canonical-file root check and throwing failure branch", helper.FullSignature(target.class.Name),
								finding.Location{File: target.file, Line: helper.LineStart, Class: target.class.Name, Method: helper.Name}))
						}
					}
					validated = validated && guarded
				}
				if !validated {
					continue
				}
				match.Severity, match.Score, match.IsCritical = types.SeverityInfo, 0, false
				match.Context = "Provider file access delegates to a resolved helper that canonicalizes the returned file, checks its root path and throws on failure."
				match.Pattern, match.EvidenceType = "provider delegated canonical-path validation", "smali_method_delegation"
				match.Metadata = map[string]string{"rule_id": "android.provider.validated_path_delegation", "finding_kind": "inventory"}
				match.Evidence = append(match.Evidence, evidence...)
				match.Explanation = &finding.Explanation{Status: "observation", Summary: match.Context,
					Limitations: []string{"Static validation of the resolved helper does not establish correct root configuration or the scope of URI grants."},
					NextChecks:  []string{"Review configured roots, path-separator boundary handling and granted URI scope."}}
				if !boundaryValidated {
					match.Severity = types.SeverityMedium
					match.Context = "Provider file access delegates to a canonical-file root prefix check, but a path-separator boundary is not established (possible CWE-22)."
					match.Pattern = "provider canonical-root prefix without established separator boundary"
					match.Metadata = map[string]string{"rule_id": "android.provider.root_prefix_boundary_review", "finding_kind": "observation"}
					match.Explanation.Summary = match.Context
				}
			}
		}
	}
}

// Reuse the root-guard proof with the file actually opened as its return value.
// The real descriptor must come from that one open, and no alternate file I/O
// or overwritten descriptor may bypass the proof.
func providerDirectCanonicalFileMethod(method *types.SmaliMethod) *types.SmaliMethod {
	openIndex, descriptorIndex, returnIndex := -1, -1, -1
	fileRegister, descriptor := "", ""
	for i, raw := range method.Body {
		line := strings.TrimSpace(raw)
		if call, ok := parseCryptoInvoke(line); ok {
			if strings.Contains(call.classDesc, "FileInputStream;") || strings.Contains(call.classDesc, "FileOutputStream;") || strings.Contains(call.classDesc, "RandomAccessFile;") {
				return nil
			}
			if call.classDesc == "Landroid/os/ParcelFileDescriptor;" && call.method == "open" {
				if openIndex >= 0 || len(call.registers) != 2 || i+1 >= len(method.Body) {
					return nil
				}
				openIndex, descriptorIndex, fileRegister = i, i+1, call.registers[0]
				descriptor, _ = moveResultObjectRegister(strings.TrimSpace(method.Body[i+1]))
				if descriptor == "" {
					return nil
				}
			}
		}
		if strings.HasPrefix(line, "return-object ") {
			if returnIndex >= 0 || descriptor == "" || strings.TrimSpace(strings.TrimPrefix(line, "return-object ")) != descriptor {
				return nil
			}
			returnIndex = i
		}
		if descriptor != "" && i > descriptorIndex && !strings.HasPrefix(line, "invoke-") && !strings.HasPrefix(line, "return-") && staticXORWrittenRegister(line) == descriptor {
			return nil
		}
	}
	if !providerInstructionDominates(method.Body, descriptorIndex, returnIndex) {
		return nil
	}
	copy := *method
	copy.Body = append([]string(nil), method.Body...)
	copy.Body[openIndex] = "return-object " + fileRegister
	copy.Body[descriptorIndex], copy.Body[returnIndex] = "", ""
	return &copy
}

// Only the helper result may reach ParcelFileDescriptor.open. A provider that
// calls a safe helper then separately opens a caller-composed path is retained.
func providerDelegatedFileCall(method *types.SmaliMethod) (types.Invoke, bool) {
	var candidate types.Invoke
	fileRegister := ""
	fileResultIndex, returnCount := -1, 0
	descriptorRegister, descriptorResultIndex := "", -1
	opened := false
	openIndex, returnIndex := -1, -1
	var fileWrites []int
	for i, raw := range method.Body {
		line := strings.TrimSpace(raw)
		call, ok := parseCryptoInvoke(line)
		if ok {
			if strings.HasSuffix(call.raw, "(Landroid/net/Uri;)Ljava/io/File;") && len(call.registers) == 2 && fileRegister == "" {
				for _, parsed := range method.Invokes {
					if parsed.Raw == line {
						candidate = parsed
					}
				}
				if i+1 < len(method.Body) {
					fileRegister, _ = moveResultObjectRegister(strings.TrimSpace(method.Body[i+1]))
					fileResultIndex = i + 1
				}
				if candidate.Method == "" || fileRegister == "" {
					return types.Invoke{}, false
				}
				continue
			}
			if call.classDesc == "Ljava/io/File;" || strings.Contains(call.classDesc, "FileInputStream;") || strings.Contains(call.classDesc, "FileOutputStream;") || strings.Contains(call.classDesc, "RandomAccessFile;") {
				return types.Invoke{}, false
			}
			if call.classDesc == "Landroid/os/ParcelFileDescriptor;" && call.method == "open" {
				if opened || len(call.registers) == 0 || call.registers[0] != fileRegister {
					return types.Invoke{}, false
				}
				opened = true
				openIndex = i
				if i+1 < len(method.Body) {
					descriptorRegister, _ = moveResultObjectRegister(strings.TrimSpace(method.Body[i+1]))
					descriptorResultIndex = i + 1
				}
			}
		}
		if !opened && fileRegister != "" && i != fileResultIndex && staticXORWrittenRegister(line) == fileRegister {
			fileWrites = append(fileWrites, i)
		}
		if descriptorRegister != "" && i != descriptorResultIndex && parseDestRegister(line) == descriptorRegister && !strings.HasPrefix(line, "invoke-") && !strings.HasPrefix(line, "return-object ") {
			return types.Invoke{}, false
		}
		if strings.HasPrefix(line, "return-object ") {
			returnCount++
			returnIndex = i
			if descriptorRegister == "" || strings.TrimSpace(strings.TrimPrefix(line, "return-object ")) != descriptorRegister {
				return types.Invoke{}, false
			}
		}
	}
	return candidate, opened && returnCount == 1 &&
		providerInstructionDominates(method.Body, fileResultIndex, openIndex, fileWrites...) &&
		providerInstructionDominates(method.Body, descriptorResultIndex, returnIndex)
}

func providerInstructionDominates(body []string, definition, use int, overwrites ...int) bool {
	if definition < 0 || definition >= use {
		return false
	}
	graph := cfg.NewCFGBuilderWithOptions(cfg.BuildOptions{DetectUnreachable: true}).Build(cfg.BuildInputFromLines("", "provider", "", body))
	var defined, used *cfg.CFGNode
	indexed := map[int]*cfg.CFGNode{}
	for _, node := range graph.Nodes {
		for _, instruction := range node.Instructions {
			indexed[instruction.Line-1] = node
			if instruction.Line == definition+1 {
				defined = node
			}
			if instruction.Line == use+1 {
				used = node
			}
		}
	}
	if defined == nil || used == nil || defined.IsUnreachable || used.IsUnreachable {
		return false
	}
	for _, overwrite := range overwrites {
		node := indexed[overwrite]
		if node == nil {
			return false
		}
		queue, seen := []*cfg.CFGNode{node}, map[*cfg.CFGNode]bool{}
		for len(queue) > 0 {
			candidate := queue[0]
			queue = queue[1:]
			if candidate == used {
				return false
			}
			if !seen[candidate] {
				seen[candidate] = true
				queue = append(queue, candidate.Successors...)
			}
		}
	}
	dominators := cfg.NewDominatorAnalyzer(graph)
	dominators.ComputeDominators()
	return dominators.Dominates(defined, used)
}

// Recognize the FileProvider helper's connected canonical-file/path/prefix
// check, not the mere presence of getCanonicalFile or SecurityException.
func providerCanonicalRootGuard(method *types.SmaliMethod) bool {
	return providerCanonicalRootGuardWithBoundaries(method, nil)
}

func providerCanonicalRootGuardWithBoundaries(method *types.SmaliMethod, boundaryCalls map[string]bool) bool {
	lines := make([]string, 0, len(method.Body))
	var sourceIndices []int
	for index, raw := range method.Body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if line != "" && !strings.HasPrefix(line, ".") {
			lines = append(lines, line)
			sourceIndices = append(sourceIndices, index)
		}
	}
	if len(lines) == 0 {
		return false
	}
	canonicalFiles, rootFiles := map[string]bool{}, map[string]bool{}
	canonicalPaths, rootPaths := map[string]string{}, map[string]bool{}
	definitions := map[string]int{}
	dominates := func(definition, use int) bool {
		return definition >= 0 && use >= 0 && providerInstructionDominates(method.Body, sourceIndices[definition], sourceIndices[use])
	}
	pending, pendingFile, guardFile, returnIndex, guardIndex := "", "", "", -1, -1
	guardRegister := ""
	guardDefinition := -1
	for i, line := range lines {
		if returnIndex >= 0 {
			if strings.HasPrefix(line, "return") {
				return false
			}
			continue
		}
		if strings.HasPrefix(line, "move-result-object ") || strings.HasPrefix(line, "move-result ") {
			reg := parseDestRegister(line)
			if guardFile != "" && reg == guardFile {
				return false
			}
			delete(canonicalFiles, reg)
			delete(rootFiles, reg)
			delete(canonicalPaths, reg)
			delete(rootPaths, reg)
			delete(definitions, reg)
			if guardRegister == reg {
				guardRegister = ""
			}
			switch pending {
			case "canonical":
				canonicalFiles[reg] = true
			case "root":
				rootFiles[reg] = true
			case "canonical_path":
				canonicalPaths[reg] = pendingFile
			case "root_path":
				rootPaths[reg] = true
			case "guard":
				guardRegister = reg
				guardDefinition = i
			}
			if pending != "" {
				definitions[reg] = i
			}
			pending = ""
			continue
		}
		pending = ""
		if call, ok := parseCryptoInvoke(line); ok {
			if call.classDesc == "Ljava/io/File;" && len(call.registers) == 1 {
				if call.method == "getCanonicalFile" {
					pending = "canonical"
				} else if call.method == "getPath" && canonicalFiles[call.registers[0]] {
					if !dominates(definitions[call.registers[0]], i) {
						return false
					}
					pending = "canonical_path"
					pendingFile = call.registers[0]
				} else if call.method == "getPath" && rootFiles[call.registers[0]] {
					if !dominates(definitions[call.registers[0]], i) {
						return false
					}
					pending = "root_path"
				}
			}
			if (call.classDesc == "Ljava/util/HashMap;" || call.classDesc == "Ljava/util/Map;" || call.classDesc == "Ljava/util/LinkedHashMap;") && call.method == "get" {
				pending = "root"
			}
			if call.classDesc == "Ljava/lang/String;" && call.method == "startsWith" && len(call.registers) == 2 && canonicalPaths[call.registers[0]] != "" && rootPaths[call.registers[1]] {
				if !dominates(definitions[call.registers[0]], i) || !dominates(definitions[call.registers[1]], i) {
					return false
				}
				pending = "guard"
				guardFile = canonicalPaths[call.registers[0]]
			}
			if boundaryCalls[call.raw] && call.opcode == "invoke-static" && len(call.registers) == 2 && canonicalPaths[call.registers[0]] != "" && rootPaths[call.registers[1]] {
				if !dominates(definitions[call.registers[0]], i) || !dominates(definitions[call.registers[1]], i) {
					return false
				}
				pending, guardFile = "guard", canonicalPaths[call.registers[0]]
			}
			continue
		}
		if strings.HasPrefix(line, "if-nez "+guardRegister+",") || strings.HasPrefix(line, "if-eqz "+guardRegister+",") {
			if guardRegister != "" {
				if !dominates(guardDefinition, i) {
					return false
				}
				guardIndex = i
			}
		}
		if strings.HasPrefix(line, "return-object ") {
			reg := strings.TrimSpace(strings.TrimPrefix(line, "return-object "))
			if returnIndex >= 0 || reg != guardFile || !canonicalFiles[reg] || guardFile == "" {
				return false
			}
			if !dominates(definitions[reg], i) {
				return false
			}
			returnIndex = i
		}
		// A reused destination cannot retain the provenance of an earlier path.
		if dest := parseDestRegister(line); dest != "" && !strings.HasPrefix(line, "check-cast ") && !strings.HasPrefix(line, "if-") && !strings.HasPrefix(line, "return-") && !strings.HasPrefix(line, "throw ") {
			if guardFile != "" && dest == guardFile {
				return false
			}
			delete(canonicalFiles, dest)
			delete(rootFiles, dest)
			delete(canonicalPaths, dest)
			delete(rootPaths, dest)
			delete(definitions, dest)
			if guardRegister == dest {
				guardRegister = ""
			}
		}
	}
	if guardIndex < 0 || returnIndex < 0 || !dominates(guardIndex, returnIndex) {
		return false
	}
	branch := lines[guardIndex]
	label := strings.TrimSpace(branch[strings.LastIndexByte(branch, ',')+1:])
	labelIndex := -1
	for i, line := range lines {
		if line == label {
			labelIndex = i
			break
		}
	}
	if labelIndex < 0 {
		return false
	}
	// No other jump may bypass the prefix test and enter its success path.
	for i, line := range lines {
		if i != guardIndex && (strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto")) && strings.HasSuffix(line, label) {
			return false
		}
	}
	var failure []string
	var success []string
	if strings.HasPrefix(branch, "if-nez ") && labelIndex > guardIndex && returnIndex > labelIndex {
		failure = lines[guardIndex+1 : labelIndex]
		success = lines[labelIndex+1 : returnIndex]
	} else if strings.HasPrefix(branch, "if-eqz ") && returnIndex > guardIndex && labelIndex > returnIndex {
		failure = lines[labelIndex+1:]
		success = lines[guardIndex+1 : returnIndex]
	} else {
		return false
	}
	for _, line := range success {
		if strings.HasPrefix(line, ":") || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.HasPrefix(line, "throw ") {
			return false
		}
	}
	exception := ""
	for _, line := range failure {
		if strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.HasPrefix(line, "return") {
			return false
		}
		if strings.HasPrefix(line, "new-instance ") && strings.HasSuffix(line, ", Ljava/lang/SecurityException;") {
			exception = parseDestRegister(line)
		} else if exception != "" && !strings.HasPrefix(line, "invoke-") && !strings.HasPrefix(line, "throw ") && parseDestRegister(line) == exception {
			exception = ""
		}
		if exception != "" && line == "throw "+exception {
			return true
		}
	}
	return false
}

// AndroidX's boundary predicate and trailing-slash normalizer have a small,
// stable instruction shape. Resolve both methods and compare their connected
// operands/branches; a class name or an isolated '/' literal is insufficient.
func providerBoundaryHelper(method *types.SmaliMethod, resolve func(cryptoInvoke) *types.SmaliMethod) bool {
	if method.Params != "Ljava/lang/String;Ljava/lang/String;" || method.ReturnType != "Z" || !method.Access.IsStatic() || len(method.TryCatches) > 0 {
		return false
	}
	var normalizer string
	var calls []cryptoInvoke
	for _, raw := range method.Body {
		if call, ok := parseCryptoInvoke(strings.TrimSpace(raw)); ok && call.opcode == "invoke-static" {
			if normalizer == "" {
				normalizer = call.raw
			}
			if call.raw != normalizer || !strings.HasSuffix(call.raw, "(Ljava/lang/String;)Ljava/lang/String;") {
				return false
			}
			calls = append(calls, call)
		}
	}
	if len(calls) != 2 {
		return false
	}
	trim := resolve(calls[0])
	if trim == nil || !trim.Access.IsStatic() || len(trim.TryCatches) > 0 {
		return false
	}
	trimParameters, ok := providerParameterRegisters(trim, 1)
	if !ok || providerInstructionShape(trim.Body, "", trimParameters...) != providerInstructionShape(strings.Split(providerTrimSlashShape, "\n"), "", "v2") {
		return false
	}
	parameters, ok := providerParameterRegisters(method, 2)
	return ok && providerInstructionShape(method.Body, normalizer, parameters...) == providerInstructionShape(strings.Split(providerBoundaryShape, "\n"), "LShape;->trim(Ljava/lang/String;)Ljava/lang/String;", "v1", "v2")
}

func providerParameterRegisters(method *types.SmaliMethod, count int) ([]string, bool) {
	first := method.Registers - count
	if method.Registers == 0 {
		found := false
		for _, raw := range method.Body {
			fields := strings.Fields(raw)
			if len(fields) == 2 && fields[0] == ".locals" {
				first, _ = strconv.Atoi(fields[1])
				found = true
				break
			}
		}
		if !found {
			return nil, false
		}
	}
	if first < 0 {
		return nil, false
	}
	parameters := make([]string, count)
	for i := range parameters {
		parameters[i] = "v" + strconv.Itoa(first+i)
	}
	return parameters, true
}

var providerShapeRegister = regexp.MustCompile(`\b[vp][0-9]+\b`)
var providerShapeLabel = regexp.MustCompile(`:[A-Za-z0-9_]+`)

func providerInstructionShape(body []string, normalizer string, parameters ...string) string {
	registers, labels := map[string]string{}, map[string]string{}
	for i, parameter := range parameters {
		registers[parameter] = "arg" + strconv.Itoa(i)
		registers["p"+strconv.Itoa(i)] = "arg" + strconv.Itoa(i)
	}
	nextRegister := 0
	var lines []string
	for _, raw := range body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if line == "" || strings.HasPrefix(line, ".") {
			continue
		}
		if normalizer != "" {
			line = strings.ReplaceAll(line, normalizer, "$trim")
		}
		line = providerShapeRegister.ReplaceAllStringFunc(line, func(register string) string {
			if name, ok := registers[register]; ok {
				return name
			}
			name := "r" + strconv.Itoa(nextRegister)
			nextRegister++
			registers[register] = name
			return name
		})
		line = providerShapeLabel.ReplaceAllStringFunc(line, func(label string) string {
			if name, ok := labels[label]; ok {
				return name
			}
			name := ":l" + strconv.Itoa(len(labels))
			labels[label] = name
			return name
		})
		fields := strings.Fields(line)
		if strings.HasPrefix(fields[0], "const/") || strings.HasPrefix(fields[0], "add-int/lit") {
			if value, err := strconv.ParseInt(fields[len(fields)-1], 0, 64); err == nil {
				fields[len(fields)-1] = strconv.FormatInt(value, 10)
			}
			if strings.HasPrefix(fields[0], "const/") {
				fields[0] = "const"
			}
		}
		lines = append(lines, strings.Join(fields, " "))
	}
	return strings.Join(lines, "\n")
}

const providerTrimSlashShape = `invoke-virtual {v2}, Ljava/lang/String;->length()I
move-result v0
if-lez v0, :done
invoke-virtual {v2}, Ljava/lang/String;->length()I
move-result v0
add-int/lit8 v0, v0, -1
invoke-virtual {v2, v0}, Ljava/lang/String;->charAt(I)C
move-result v0
const/16 v1, 47
if-ne v0, v1, :done
invoke-virtual {v2}, Ljava/lang/String;->length()I
move-result v0
add-int/lit8 v0, v0, -1
const/4 v1, 0
invoke-virtual {v2, v1, v0}, Ljava/lang/String;->substring(II)Ljava/lang/String;
move-result-object v2
:done
return-object v2`

const providerBoundaryShape = `invoke-static {v1}, LShape;->trim(Ljava/lang/String;)Ljava/lang/String;
move-result-object v1
invoke-static {v2}, LShape;->trim(Ljava/lang/String;)Ljava/lang/String;
move-result-object v2
invoke-virtual {v1, v2}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
move-result v0
if-nez v0, :yes
new-instance v0, Ljava/lang/StringBuilder;
invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
invoke-virtual {v0, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
const/16 v2, 47
invoke-virtual {v0, v2}, Ljava/lang/StringBuilder;->append(C)Ljava/lang/StringBuilder;
invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
move-result-object v2
invoke-virtual {v1, v2}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
move-result v1
if-eqz v1, :no
goto :yes
:no
const/4 v1, 0
goto :done
:yes
const/4 v1, 1
:done
return v1`
