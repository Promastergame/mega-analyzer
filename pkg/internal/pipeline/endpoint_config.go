package pipeline

import (
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// configuredPortForIP pairs explicit HOST/PORT fields in the same class.
// Unlike proximity, adjacent constant-to-field assignments retain ownership
// when a compiler stores the port as a decimal string rather than an integer.
// Ambiguous configurations are left unresolved.
func configuredPortForIP(class *types.SmaliClass, ip string) string {
	if class == nil {
		return ""
	}
	values := make(map[string]string)
	put := func(field, value string) {
		field = strings.ToUpper(field)
		if old, ok := values[field]; ok && old != value {
			values[field] = ""
		} else if !ok {
			values[field] = value
		}
	}
	for _, field := range class.Fields {
		if field.Value != "" {
			value := field.Value
			if unquoted, err := strconv.Unquote(value); err == nil {
				value = unquoted
			}
			put(field.Name, value)
		}
	}
	for _, method := range class.Methods {
		if method.Name != "<clinit>" {
			continue
		}
		for i := 1; i < len(method.Instructions); i++ {
			store, constant := method.Instructions[i], method.Instructions[i-1]
			if !strings.HasPrefix(store.Opcode, "sput") || !strings.HasPrefix(constant.Opcode, "const") {
				continue
			}
			_, storeArgs, ok := strings.Cut(strings.TrimSpace(store.Raw), " ")
			if !ok {
				continue
			}
			reg, target, ok := strings.Cut(storeArgs, ",")
			if !ok {
				continue
			}
			owner, fieldType, ok := strings.Cut(strings.TrimSpace(target), "->")
			if !ok || devicePostClass(owner) != devicePostClass(class.Name) {
				continue
			}
			field, _, ok := strings.Cut(fieldType, ":")
			if !ok {
				continue
			}
			_, constArgs, ok := strings.Cut(strings.TrimSpace(constant.Raw), " ")
			if !ok {
				continue
			}
			constReg, raw, ok := strings.Cut(constArgs, ",")
			if !ok || strings.TrimSpace(reg) != strings.TrimSpace(constReg) {
				continue
			}
			value := strings.TrimSpace(raw)
			if strings.HasPrefix(constant.Opcode, "const-string") {
				var err error
				value, err = strconv.Unquote(value)
				if err != nil {
					continue
				}
			} else if constant.Opcode != "const" && constant.Opcode != "const/16" && constant.Opcode != "const/4" {
				continue
			}
			put(field, value)
		}
	}
	for _, pair := range [][2]string{{"HOST", "PORT"}, {"SERVER_HOST", "SERVER_PORT"}, {"SERVER_IP", "SERVER_PORT"}} {
		if values[pair[0]] == ip {
			return validPortNumber(values[pair[1]])
		}
	}
	return ""
}
