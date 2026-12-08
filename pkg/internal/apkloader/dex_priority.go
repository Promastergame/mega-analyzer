package apkloader

import "strings"

// Stable partitioning preserves every declaration, including obfuscated code
// and classes outside the manifest namespace. It prevents lexically earlier
// padding packages from consuming the whole time/static-ownership budget.
func prioritizeDEXClasses(classes []*ClassDef, prefix string) []*ClassDef {
	prefix = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(prefix), "L"), ";")
	prefix = strings.Trim(strings.ReplaceAll(prefix, ".", "/"), "/")
	if prefix == "" {
		return classes
	}
	prefix = "L" + prefix + "/"
	ordered := make([]*ClassDef, 0, len(classes))
	for _, class := range classes {
		if class != nil && strings.HasPrefix(class.ClassName, prefix) {
			ordered = append(ordered, class)
		}
	}
	for _, class := range classes {
		if class == nil || !strings.HasPrefix(class.ClassName, prefix) {
			ordered = append(ordered, class)
		}
	}
	return ordered
}
