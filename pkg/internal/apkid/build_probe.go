package apkid

import (
	"context"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/apkloader"
)

// DEX string pools mix app and SDK constants. Co-occurrence of Build fields and
// "unknown" is not an emulator check: require a comparison with a known marker
// and use of its result within the method that reads the field.
func filterBuildProbeMatches(ctx context.Context, hits []EvalResult, kind string, data []byte) []EvalResult {
	needed := false
	for _, hit := range hits {
		if isBuildProbeRule(hit.Rule.ID) {
			needed = true
			break
		}
	}
	if !needed {
		return hits
	}
	probes := map[string]string{}
	probeReasons := map[string]string{}
	scan := func(class, ir string) error {
		if kind == "smali" {
			for _, line := range strings.Split(ir, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), ".class ") {
					parts := strings.Fields(line)
					class = parts[len(parts)-1]
					break
				}
			}
		}
		path := "smali/" + strings.TrimSuffix(strings.TrimPrefix(class, "L"), ";") + ".smali"
		library := loaderSourceFilter.ClassifyForPipeline(path).IsLibrary
		for _, part := range strings.Split(ir, ".method ")[1:] {
			method, _, complete := strings.Cut(part, ".end method")
			if !complete || !strings.Contains(method, "Ljava/lang/String;->") {
				continue
			}
			header, _, _ := strings.Cut(method, "\n")
			for _, field := range comparedBuildFields(method) {
				rule := "anti_vm.build_fingerprint"
				if field == "MANUFACTURER" {
					rule = "anti_vm.build_manufacturer"
				}
				// Prefer an app-owned witness when one DEX mixes app and SDK code.
				if probes[rule] != "" && probeReasons[rule] == "" && library {
					continue
				}
				probes[rule] = class + "->" + strings.TrimSpace(header) + ": Build." + field + " compared with an emulator marker; comparison result is used"
				probeReasons[rule] = ""
				if library {
					probeReasons[rule] = "Build probe belongs to a third-party SDK; retained as inventory without app anti-analysis attribution"
				}
			}
		}
		return ctx.Err()
	}
	switch kind {
	case "smali":
		_ = scan("smali", string(data))
	case "dex":
		_ = apkloader.WalkDEXClassIRBytes(ctx, data, scan)
	}
	kept := hits[:0]
	for _, hit := range hits {
		if isBuildProbeRule(hit.Rule.ID) {
			if evidence := probes[hit.Rule.ID]; evidence != "" {
				hit.Evidence = evidence
				hit.ObservationReason = probeReasons[hit.Rule.ID]
			} else {
				continue
			}
		}
		kept = append(kept, hit)
	}
	return kept
}

// Keep a small straight-line register provenance map. Unrelated comparisons in
// the same method and overwritten field/marker registers must not validate a
// Build probe. This is deliberately narrower than full control-flow analysis.
func comparedBuildFields(method string) []string {
	type value struct {
		field      string
		marker     bool
		comparison string
	}
	registers := map[string]value{}
	var pending value
	var fields []string
	for _, raw := range strings.Split(method, "\n") {
		line := strings.TrimSpace(raw)
		parts := strings.Fields(line)
		if len(parts) < 2 || strings.HasPrefix(line, ".") || strings.HasPrefix(line, "#") {
			continue
		}
		op, dst := parts[0], strings.TrimSuffix(parts[1], ",")
		if strings.HasPrefix(op, "if-") || op == "return" {
			if field := registers[dst].comparison; field != "" {
				fields = append(fields, field)
			}
			continue
		}
		if strings.HasPrefix(op, "invoke-") {
			pending = value{}
			compares := false
			for _, name := range []string{"equals", "equalsIgnoreCase", "startsWith", "contains", "matches"} {
				compares = compares || strings.Contains(line, "Ljava/lang/String;->"+name+"(")
			}
			args := buildProbeRegisters(line)
			if compares && len(args) >= 2 {
				a, b := registers[args[0]], registers[args[1]]
				if a.field != "" && b.marker {
					pending.comparison = a.field
				} else if b.field != "" && a.marker {
					pending.comparison = b.field
				}
			}
			if len(args) > 0 && (strings.Contains(line, "Ljava/lang/String;->toLowerCase(") || strings.Contains(line, "Ljava/lang/String;->toUpperCase(") || strings.Contains(line, "Ljava/lang/String;->trim()")) {
				pending = registers[args[0]]
			}
			continue
		}
		if strings.HasPrefix(op, "move-result") {
			registers[dst] = pending
			pending = value{}
			continue
		}
		pending = value{}
		if (op == "move" || strings.HasPrefix(op, "move/") || strings.HasPrefix(op, "move-object")) && len(parts) >= 3 {
			registers[dst] = registers[parts[2]]
			continue
		}
		if strings.HasPrefix(op, "sget-object") {
			v := value{}
			for _, field := range []string{"FINGERPRINT", "MODEL", "MANUFACTURER"} {
				if strings.Contains(line, "Landroid/os/Build;->"+field+":") {
					v.field = field
				}
			}
			registers[dst] = v
			continue
		}
		if strings.HasPrefix(op, "const-string") {
			v := value{}
			_, literal, _ := strings.Cut(line, ",")
			literal = strings.ToLower(strings.TrimSpace(literal))
			for _, marker := range []string{"\"generic", "\"unknown\"", "sdk_gphone", "google_sdk", "genymotion", "vbox", "goldfish", "ranchu"} {
				v.marker = v.marker || strings.Contains(literal, marker)
			}
			registers[dst] = v
			continue
		}
		if strings.HasPrefix(dst, "v") || strings.HasPrefix(dst, "p") {
			delete(registers, dst)
		}
	}
	return fields
}

func buildProbeRegisters(line string) []string {
	_, args, ok := strings.Cut(line, "{")
	if !ok {
		return nil
	}
	args, _, ok = strings.Cut(args, "}")
	if !ok {
		return nil
	}
	if start, end, ranged := strings.Cut(args, ".."); ranged {
		start, end = strings.TrimSpace(start), strings.TrimSpace(end)
		if len(start) < 2 || len(end) < 2 || start[0] != end[0] {
			return nil
		}
		a, errA := strconv.Atoi(start[1:])
		b, errB := strconv.Atoi(end[1:])
		if errA != nil || errB != nil || a < 0 || b < a || b-a > 16 {
			return nil
		}
		var out []string
		for i := a; i <= b; i++ {
			out = append(out, string(start[0])+strconv.Itoa(i))
		}
		return out
	}
	regs := strings.Split(args, ",")
	for i := range regs {
		regs[i] = strings.TrimSpace(regs[i])
	}
	return regs
}

func isBuildProbeRule(id string) bool {
	return id == "anti_vm.build_fingerprint" || id == "anti_vm.build_manufacturer"
}
