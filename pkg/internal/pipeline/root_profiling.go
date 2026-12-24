package pipeline

import (
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const rootProfilingRule = "android.collection.root_status_profile"

type rootProfileWitness struct {
	location finding.Location
	end      int
	evidence []finding.Evidence
}

// Root-status collection is a use of a root check, not evidence that execution
// is suppressed on rooted devices. Only a straight-line register path into a
// structured profile map qualifies; co-present strings and calls do not.
func rootProfileWitnesses(result *types.AnalysisResult) []rootProfileWitness {
	if result == nil {
		return nil
	}
	var out []rootProfileWitness
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || file.IsLibrary || !file.IsAppCode || file.SmaliClass == nil {
			continue
		}
		for i := range file.SmaliClass.Methods {
			method := &file.SmaliClass.Methods[i]
			if witness, ok := rootProfileMethodWitness(path, file.SmaliClass.Name, method); ok {
				out = append(out, witness)
			}
		}
	}
	return out
}

func rootProfileMethodWitness(path, class string, method *types.SmaliMethod) (rootProfileWitness, bool) {
	if len(method.Invokes) > 0 {
		candidate := false
		for _, call := range method.Invokes {
			name := strings.ToLower(call.Method)
			candidate = candidate || name == "isrooted" || name == "isdevicerooted" || name == "hasroot" || name == "checkroot"
		}
		if !candidate {
			return rootProfileWitness{}, false
		}
	}
	witness := rootProfileWitness{location: finding.Location{File: path, Class: class, Method: method.Name, Line: method.LineStart}, end: method.LineEnd}
	type probe struct {
		evidence finding.Evidence
		mapID    string
		unsafe   bool
	}
	var probes []probe
	values := map[string]int{}
	stringsByReg := map[string]string{}
	maps := map[string]string{}
	profileKeys := map[string]map[string]bool{}
	pending := 0
	for index, raw := range method.Body {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ".") {
			continue
		}
		// No branch joining, exception flow or unrolled-loop assumptions.
		if strings.HasPrefix(line, ":") || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.Contains(line, "switch") {
			return rootProfileWitness{}, false
		}
		loc := witness.location
		loc.Line = method.LineStart + index
		if strings.HasPrefix(line, "invoke-") {
			pending = 0
			call, ok := parseCryptoInvoke(line)
			if !ok {
				return rootProfileWitness{}, false
			}
			regs := call.registers
			name := strings.ToLower(call.method)
			if (name == "isrooted" || name == "isdevicerooted" || name == "hasroot" || name == "checkroot") && strings.HasSuffix(call.raw, ")Z") {
				probes = append(probes, probe{evidence: finding.NewEvidence("root_profile_value", "Root-status value producer", call.raw, loc)})
				pending = len(probes)
				continue
			}
			if call.classDesc == "Ljava/lang/Boolean;" && call.method == "valueOf" && len(regs) == 1 {
				pending = values[regs[0]]
				continue
			}
			if (call.classDesc == "Ljava/util/Map;" || call.classDesc == "Ljava/util/HashMap;" || call.classDesc == "Ljava/util/LinkedHashMap;") && call.method == "put" && len(regs) == 3 {
				mapID := maps[regs[0]]
				if mapID == "" {
					mapID = path + ":" + strconv.Itoa(loc.Line)
					maps[regs[0]] = mapID
				}
				key := strings.ToLower(stringsByReg[regs[1]])
				if profileKeys[mapID] == nil {
					profileKeys[mapID] = map[string]bool{}
				}
				switch key {
				case "deviceid", "android_id", "modelname", "androidv", "batterypercentage", "cpuarchitecture", "issdcardavailable":
					profileKeys[mapID][key] = true
				}
				if id := values[regs[2]]; id > 0 {
					if key != "isrooted" && key != "rooted" && key != "isdevicerooted" {
						probes[id-1].unsafe = true
					} else {
						probes[id-1].mapID = mapID
						witness.evidence = append(witness.evidence, finding.NewEvidence("root_profile_map_write", "Root result stored as a structured profile field", line, loc))
					}
				}
				continue
			}
			for _, reg := range regs {
				if id := values[reg]; id > 0 {
					probes[id-1].unsafe = true
				}
			}
			continue
		}
		dest := parseDestRegister(line)
		if strings.HasPrefix(line, "return") || strings.HasPrefix(line, "throw") || strings.HasPrefix(line, "iput") || strings.HasPrefix(line, "sput") || strings.HasPrefix(line, "aput") {
			if id := values[dest]; id > 0 {
				probes[id-1].unsafe = true
			}
			pending = 0
			continue
		}
		if strings.HasPrefix(line, "move-result") {
			delete(values, dest)
			delete(stringsByReg, dest)
			delete(maps, dest)
			if pending > 0 {
				values[dest] = pending
			}
			pending = 0
			continue
		}
		pending = 0
		if strings.HasPrefix(line, "move") {
			if parts := strings.Split(line, ","); len(parts) == 2 {
				source := strings.TrimSpace(parts[1])
				values[dest], stringsByReg[dest], maps[dest] = values[source], stringsByReg[source], maps[source]
				continue
			}
		}
		if strings.HasPrefix(line, "check-cast") {
			continue
		}
		// Unsupported instructions must not hide a second use of the value.
		operands := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == '{' || r == '}' })
		if len(operands) > 1 {
			for _, reg := range operands[1:] {
				if id := values[reg]; id > 0 && !(reg == dest && (strings.HasPrefix(line, "const") || strings.HasPrefix(line, "new-instance"))) {
					probes[id-1].unsafe = true
				}
			}
		}
		delete(values, dest)
		delete(stringsByReg, dest)
		delete(maps, dest)
		if strings.HasPrefix(line, "const-string") {
			if reg, value, ok := parseConstStringLine(line); ok {
				stringsByReg[reg] = value
			}
		} else if strings.HasPrefix(line, "new-instance") {
			maps[dest] = path + ":" + strconv.Itoa(loc.Line)
		}
	}
	if len(probes) == 0 || len(method.TryCatches) > 0 {
		return rootProfileWitness{}, false
	}
	for _, probe := range probes {
		if probe.unsafe || probe.mapID == "" || len(profileKeys[probe.mapID]) < 2 {
			return rootProfileWitness{}, false
		}
		witness.evidence = append(witness.evidence, probe.evidence)
	}
	return witness, true
}

// Run before result collection so category counts, legacy scoring and typed
// reports all see the same interpretation of the confirmed caller.
func normalizeRootProfilingMatches(file *types.FileAnalysis) {
	if file == nil || file.IsLibrary || !file.IsAppCode || file.SmaliClass == nil {
		return
	}
	for i := range file.SmaliClass.Methods {
		witness, ok := rootProfileMethodWitness(file.Path, file.SmaliClass.Name, &file.SmaliClass.Methods[i])
		if !ok {
			continue
		}
		for j := range file.Matches {
			match := &file.Matches[j]
			if match.Category != types.CategoryRootDetection && match.Category != types.CategoryRootBypass {
				continue
			}
			if match.MethodName != witness.location.Method && match.Method != witness.location.Method && !(match.Line > 0 && match.Line >= witness.location.Line && match.Line <= witness.end) {
				continue
			}
			match.Category, match.Severity, match.Score, match.IsCritical = types.CategoryDeviceIdentifierObservation, types.SeverityInfo, 0, false
			if match.Metadata == nil {
				match.Metadata = map[string]string{}
			}
			match.Metadata["rule_id"], match.Metadata["finding_kind"] = rootProfilingRule, "inventory"
			match.Metadata["title"] = "Root status collected in a device profile"
			match.Metadata["rule_name"] = match.Metadata["title"]
			match.Context = "A root-check result flows into a root-status field of a structured device-profile map. An anti-analysis gate is not established by this value path."
			match.Evidence = append([]finding.Evidence(nil), witness.evidence...)
			match.Explanation = &finding.Explanation{Status: "observation", Summary: match.Context,
				Limitations: []string{"The local map-write path does not prove execution, transmission or the absence of independent root checks."}}
		}
	}
}

func normalizeRootProfilingFindings(result *types.AnalysisResult, items []finding.Finding) []finding.Finding {
	witnesses := rootProfileWitnesses(result)
	if len(witnesses) == 0 {
		return items
	}
	const description = "A root-check result is boxed or moved and stored under a root-status key in the same map as device-profile fields. This is device profiling; this value path does not establish an anti-analysis gate or anti-debugging behavior."
	out := make([]finding.Finding, 0, len(items)+len(witnesses))
	for _, item := range items {
		profiled := false
		if item.Category == string(types.CategoryRootDetection) || item.Category == string(types.CategoryRootBypass) || item.RuleID == rootProfilingRule || item.RuleID == "evasion_root_detection" {
			for _, witness := range witnesses {
				for _, loc := range item.Locations {
					if loc.File == witness.location.File && (loc.Method != "" && loc.Method == witness.location.Method || loc.Line > 0 && loc.Line >= witness.location.Line && loc.Line <= witness.end) {
						profiled = true
					}
				}
			}
		}
		if !profiled {
			out = append(out, item)
		}
	}
	for _, witness := range witnesses {
		item := finding.FromLegacy(finding.LegacyInput{RuleID: rootProfilingRule, Detector: "android_value_use", Kind: finding.KindInventory,
			Category: string(types.CategoryDeviceIdentifierObservation), Title: "Root status collected in a device profile", Description: description,
			Severity: "info", Confidence: .95, EvidenceType: "root_profile_map_write", Evidence: witness.evidence[0].Snippet, Location: witness.location})
		item.Evidence = witness.evidence
		item.Explanation = &finding.Explanation{Status: "observation", Summary: description,
			Limitations: []string{"The bounded local value path does not prove transmission, recipient ownership, runtime execution or the absence of other root checks elsewhere."},
			NextChecks:  []string{"Trace the profile map into Firebase or other network arguments; inspect independent branch-controlled root-check uses separately."}}
		out = append(out, item)
	}
	return finding.Dedupe(out)
}
