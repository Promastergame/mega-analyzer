package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// Resolve only a concrete register producer in the current straight-line
// block. An unrelated preceding constant/invoke is not an argument witness.
func decryptorRegisterProducer(body []string, index int, register string) (string, cryptoInvoke, bool) {
	for i := index - 1; i >= max(0, index-80); i-- {
		line := strings.TrimSpace(body[i])
		fields := strings.Fields(strings.ReplaceAll(line, ",", " "))
		if len(fields) == 0 || strings.HasPrefix(line, ".") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, ":") || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") {
			return "", cryptoInvoke{}, false
		}
		if len(fields) < 2 || fields[1] != register {
			continue
		}
		switch {
		case strings.HasPrefix(fields[0], "const-string"):
			value, ok := parseConstStringLineDecryptor(line)
			return value, cryptoInvoke{}, ok
		case strings.HasPrefix(fields[0], "move-object") && len(fields) == 3:
			register = fields[2]
		case fields[0] == "move-result-object":
			for i--; i >= 0; i-- {
				previous := strings.TrimSpace(body[i])
				if previous == "" || strings.HasPrefix(previous, ".") || strings.HasPrefix(previous, "#") {
					continue
				}
				call, ok := parseCryptoInvoke(previous)
				return "", call, ok
			}
			return "", cryptoInvoke{}, false
		default:
			return "", cryptoInvoke{}, false
		}
	}
	return "", cryptoInvoke{}, false
}

func decryptorStringArgument(class *types.SmaliClass, body []string, index int, register string) string {
	literal, call, ok := decryptorRegisterProducer(body, index, register)
	if !ok {
		return decryptorInlineCharString(class, body, index, register)
	}
	if literal != "" {
		return literal
	}
	if !decryptorParameterlessCall(call) ||
		!strings.HasSuffix(call.raw, "()Ljava/lang/String;") || serviceClassDescriptor(call.classDesc) != serviceClassDescriptor(class.Name) {
		return ""
	}
	value, err := evaluateSmaliMethod(class, call.method, 0)
	if err != nil {
		return ""
	}
	text, _ := value.(string)
	return text
}

func decryptorParameterlessCall(call cryptoInvoke) bool {
	return strings.HasPrefix(call.opcode, "invoke-static") && len(call.registers) == 0 ||
		(strings.HasPrefix(call.opcode, "invoke-virtual") || strings.HasPrefix(call.opcode, "invoke-direct")) && len(call.registers) == 1
}

// The String can be built inline before getAssets(), rather than returned by
// a helper. Evaluate only the pure prefix ending at its constructor; the
// Android/file calls after that boundary are never interpreted or invoked.
func decryptorInlineCharString(class *types.SmaliClass, body []string, index int, register string) string {
	for i := index - 1; i >= max(0, index-80); i-- {
		line := strings.TrimSpace(body[i])
		call, ok := parseCryptoInvoke(line)
		if ok && call.raw == "Ljava/lang/String;-><init>([C)V" && len(call.registers) == 2 && call.registers[0] == register {
			prefix := append([]string(nil), body[:i+1]...)
			prefix = append(prefix, "return-object "+register)
			for j, raw := range body {
				if strings.HasPrefix(strings.TrimSpace(raw), ".array-data") && j > 0 {
					prefix = append(prefix, body[j-1])
					for ; j < len(body); j++ {
						prefix = append(prefix, body[j])
						if strings.HasPrefix(strings.TrimSpace(body[j]), ".end array-data") {
							break
						}
					}
				}
			}
			state := &emuState{regs: map[string]any{}, statics: map[string]any{}}
			if err := emulateMethodBody(class, state, &types.SmaliMethod{Body: prefix}); err != nil {
				return ""
			}
			text, _ := state.regs["__return"].(string)
			return text
		}
		fields := strings.Fields(strings.ReplaceAll(line, ",", " "))
		if len(fields) >= 2 && fields[1] == register {
			return ""
		}
	}
	return ""
}
