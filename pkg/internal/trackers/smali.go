package trackers

import (
	"strings"

	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/types"
)

// The same structural uncertainty guard applies to extracted Smali and DEX.
// Signature-only parsing avoids retaining method bodies while scanning source
// trees. Malformed/partial legacy text keeps the existing matching behavior.
func (idx *matcherIndex) scanSmali(file string, data []byte) {
	reason := ""
	if len(idx.patternAC.SearchWithPositions(bytesStringView(data))) > 0 {
		reader := parser.NewSmaliParser(string(data))
		class, err := reader.ParseSignatures()
		if err == nil && class != nil {
			// The signature parser's repeated capture can retain only the
			// last method modifier. Read the declaration's complete modifier
			// list so private/static direct methods match the DEX partition.
			lines := reader.Lines()
			for i := range class.Methods {
				method := &class.Methods[i]
				if method.LineStart > 0 && method.LineStart <= len(lines) {
					parts := strings.Fields(lines[method.LineStart-1])
					if len(parts) >= 2 && parts[0] == ".method" {
						method.Access = types.ParseAccessFlags(parts[1 : len(parts)-1])
					}
				}
			}
		}
		if err == nil && (looksGeneratedSmaliClass(class) || looksGeneratedSmaliCompanion(class)) {
			reason = generatedNamespaceReason
		}
	}
	idx.scanText(file, data, reason)
}

func looksGeneratedSmaliClass(class *types.SmaliClass) bool {
	if class == nil {
		return false
	}
	tag, version := false, false
	for _, field := range class.Fields {
		if field.Access.IsStatic() {
			tag = tag || field.Name == "TAG" && field.Type == "Ljava/lang/String;"
			version = version || field.Name == "VERSION" && field.Type == "I"
		}
	}
	var virtual []generatedMethodShape
	for _, method := range class.Methods {
		if method.IsConstructor() || method.Access.IsStatic() || method.Access.IsPrivate() {
			continue
		}
		virtual = append(virtual, generatedMethodShape{method.Name, method.Params, method.ReturnType})
	}
	return generatedNamespaceShape(parsedSmaliDescriptor(class.Name), parsedSmaliDescriptor(class.SuperClass), len(class.Interfaces), tag, version, virtual)
}

func looksGeneratedSmaliCompanion(class *types.SmaliClass) bool {
	if class == nil {
		return false
	}
	methods := make([]generatedMethodShape, 0, len(class.Methods))
	for _, method := range class.Methods {
		methods = append(methods, generatedMethodShape{method.Name, method.Params, method.ReturnType})
	}
	return generatedCompanionShape(parsedSmaliDescriptor(class.Name), parsedSmaliDescriptor(class.SuperClass), len(class.Interfaces), len(class.Fields), methods)
}

func parsedSmaliDescriptor(name string) string {
	if name == "" {
		return ""
	}
	return "L" + strings.ReplaceAll(name, ".", "/") + ";"
}
