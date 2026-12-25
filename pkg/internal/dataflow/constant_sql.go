package dataflow

import "strings"

// A malformed payload elsewhere can make the conservative CFG pool every
// definition in a method. A literal established in the same straight-line
// block still proves the consumed string is constant. Never cross a label,
// branch, unknown opcode or non-literal definition to make that proof.
func (s *sliceState) localConstantSQL(method methodData, before int, register string) bool {
	if s.hasUnlabeledBranch(method) {
		return false
	}
	for i := before; i >= 0; i-- {
		if i&255 == 0 && s.stopped() {
			return false
		}
		line := cleanSmali(method.Body[i])
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if strings.HasPrefix(fields[0], ":") {
			return false
		}
		if strings.HasPrefix(fields[0], ".") {
			if fields[0] == ".line" || fields[0] == ".local" || fields[0] == ".end" && len(fields) > 1 && fields[1] == "local" {
				continue
			}
			return false
		}
		if _, known := cfgOpcodeUnits[fields[0]]; !known {
			return false
		}
		if strings.HasPrefix(fields[0], "if-") || strings.HasPrefix(fields[0], "goto") || strings.Contains(fields[0], "switch") || strings.HasPrefix(fields[0], "return") || fields[0] == "throw" {
			return false
		}
		n := cfgInstruction{op: fields[0], fields: smaliFields(line)}
		if call, ok := parseInvoke(line); ok {
			n.call = &call
		}
		if !n.defines(register) {
			continue
		}
		if strings.HasPrefix(n.op, "const-string") {
			return true
		}
		if strings.HasPrefix(n.op, "move-object") && len(n.fields) >= 3 {
			register = n.fields[2]
			continue
		}
		return false
	}
	return false
}
