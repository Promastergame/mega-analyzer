package dataflow

import "strings"

func constantStringSink(sink sinkModel) bool {
	switch sink.category {
	case "sql_injection", "webview_injection", "webview_untrusted_origin", "javascript_injection":
		return true
	default:
		return false
	}
}

// Prove a local Intent's destination independently of its payload. Tainted
// extras (or a reused register in a damaged CFG) do not let the sender select
// the component when the app constructs an explicit Intent to its own class.
// Keep this proof inside one short, known straight-line block. Branch merges,
// escaped objects and unmodeled mutations remain eligible for normal slicing.
func (s *sliceState) localFixedExplicitIntent(method methodData, before int, register, appPackage string, classes map[string]classData) bool {
	if s.hasUnlabeledBranch(method) {
		return false
	}
	start := before + 1
	for i := before; i >= 0 && before-i < 256; i-- {
		line := cleanSmali(method.Body[i])
		fields := strings.Fields(line)
		if len(fields) == 0 {
			start = i
			continue
		}
		op := fields[0]
		if strings.HasPrefix(op, ":") || strings.HasPrefix(op, "if-") || strings.HasPrefix(op, "goto") || strings.Contains(op, "switch") || strings.HasPrefix(op, "return") || op == "throw" {
			break
		}
		if strings.HasPrefix(op, ".") {
			if op == ".line" || op == ".local" || op == ".locals" || op == ".registers" || op == ".end" && len(fields) > 1 && fields[1] == "local" {
				start = i
				continue
			}
			break
		}
		if _, known := cfgOpcodeUnits[op]; !known {
			break
		}
		start = i
	}
	aliases := map[string]int{}
	classLiterals := map[string]string{}
	targets := map[int]string{}
	escaped := map[int]bool{}
	pending := 0
	for i := start; i <= before; i++ {
		line := cleanSmali(method.Body[i])
		f := smaliFields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], ".") {
			continue
		}
		op := f[0]
		if call, ok := parseInvoke(line); ok {
			pending = 0
			for arg, reg := range call.registers {
				origin := aliases[reg]
				if origin == 0 {
					continue
				}
				if arg != 0 || call.isStatic || !strings.HasPrefix(call.signature, "Landroid/content/Intent;->") {
					targets[origin] = ""
					escaped[origin] = true
					continue
				}
				switch call.signature {
				case "Landroid/content/Intent;-><init>(Landroid/content/Context;Ljava/lang/Class;)V", "Landroid/content/Intent;->setClass(Landroid/content/Context;Ljava/lang/Class;)Landroid/content/Intent;":
					targets[origin] = classLiterals[callArgumentRegister(call, 1)]
				case "Landroid/content/Intent;-><init>()V":
					targets[origin] = ""
				default:
					if !intentPayloadMutation(call.signature) {
						targets[origin] = ""
					}
				}
				if strings.HasSuffix(call.signature, ")Landroid/content/Intent;") {
					pending = origin
				}
			}
			continue
		}
		if len(f) < 2 {
			pending = 0
			continue
		}
		dest := f[1]
		if strings.HasPrefix(op, "iput") || strings.HasPrefix(op, "sput") || strings.HasPrefix(op, "aput") {
			if origin := aliases[dest]; origin != 0 {
				targets[origin] = ""
				escaped[origin] = true
			}
		}
		if definesRegister(op) {
			origin, literal := 0, ""
			switch {
			case op == "new-instance" && len(f) >= 3 && f[2] == "Landroid/content/Intent;":
				origin = i + 1
			case op == "const-class" && len(f) >= 3:
				literal = f[2]
			case strings.HasPrefix(op, "move-object") && len(f) >= 3:
				origin, literal = aliases[f[2]], classLiterals[f[2]]
			case op == "move-result-object":
				origin = pending
			case op == "check-cast":
				origin, literal = aliases[dest], classLiterals[dest]
			}
			aliases[dest], classLiterals[dest] = origin, literal
		}
		pending = 0
	}
	target := targets[aliases[register]]
	if target == "" || escaped[aliases[register]] {
		return false
	}
	if appPackage != "" && !strings.HasPrefix(target, "L"+strings.ReplaceAll(appPackage, ".", "/")+"/") {
		return false
	}
	_, knownClass := classes[target]
	return knownClass
}

// A numeric branch can enter the middle of an otherwise straight-line
// source block without a label. Leave those methods to CFG slicing.
func (s *sliceState) hasUnlabeledBranch(method methodData) bool {
	for i, raw := range method.Body {
		if i&255 == 0 && s.stopped() {
			return true // incomplete scan cannot justify a local proof
		}
		f := smaliFields(cleanSmali(raw))
		if len(f) == 0 {
			continue
		}
		if strings.Contains(f[0], "switch") || len(f) > 1 && (strings.HasPrefix(f[0], "if-") || strings.HasPrefix(f[0], "goto")) && !strings.HasPrefix(f[len(f)-1], ":") {
			return true
		}
	}
	return false
}

func intentPayloadMutation(signature string) bool {
	for _, method := range []string{"putExtra", "putExtras", "replaceExtras", "setAction", "setData", "setType", "setDataAndType", "addFlags", "setFlags", "setPackage", "addCategory", "removeCategory", "removeExtra"} {
		if methodMatches("Landroid/content/Intent;->"+method, signature) {
			return true
		}
	}
	return false
}
