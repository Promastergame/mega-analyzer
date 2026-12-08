package apkloader

import (
	"strings"
	"unicode"
)

// IsTrivialDEXPadding recognizes large families of constant/getter classes by
// their complete instruction bodies. Package names alone never exclude code.
// References remain available to the callee resolver if real code calls them.
func (p *DEXParser) IsTrivialDEXPadding(c *ClassDef) bool {
	if c == nil || c.SuperClass != "Ljava/lang/Object;" || len(c.Interfaces) != 0 || len(c.StaticFields) != 0 ||
		len(c.VirtualMethods) < 8 || len(c.DirectMethods) != 1 || len(c.InstanceFields) > 4 || len(c.Annotations) != 0 {
		return false
	}
	// Source metadata can carry URLs/secrets even when instruction bodies are
	// inert. Only an absent source or the compiler's fixed-size mapping hash
	// permits bypassing the ordinary metadata/string detectors.
	if c.SourceFile != "" {
		hash, ok := strings.CutPrefix(c.SourceFile, "r8-map-id-")
		if !ok || len(hash) != 64 || strings.Trim(hash, "0123456789abcdef") != "" {
			return false
		}
	}
	if c.DirectMethods[0] == nil || c.DirectMethods[0].Name != "<init>" {
		return false
	}
	for _, field := range c.InstanceFields {
		if field == nil || len(field.Annotations) != 0 {
			return false
		}
	}
	methods := append(append([]*EncodedMethod(nil), c.DirectMethods...), c.VirtualMethods...)
	for _, m := range methods {
		if m == nil || len(m.Parameters) != 0 || m.AccessFlags&(0x100|0x400|0x20|0x20000) != 0 || len(m.Annotations) != 0 {
			return false
		}
		code := m.EnsureCode()
		if code == nil || len(code.Insns) == 0 || len(code.Insns) > 32 || len(code.Tries) != 0 {
			return false
		}
		insns := DecodeMethodIR(code.Insns, nil)
		if len(insns) < 2 || len(insns) > 12 {
			return false
		}
		for _, in := range insns {
			if in.Size == 0 || uint32(in.Size) != opcodeMetaTable[in.Op].Size || int(in.Offset)+int(in.Size) > len(code.Insns) {
				return false
			}
			switch {
			case in.Op >= 0x01 && in.Op <= 0x09, in.Op >= 0x0e && in.Op <= 0x19:
				// Register moves, returns and primitive constants only.
			case in.Op == 0x1a || in.Op == 0x1b:
				value := p.GetStringByIndex(in.RefIdx)
				if value == "" || len(value) > 16 {
					return false
				}
				for _, ch := range value {
					if !unicode.IsDigit(ch) || ch > '9' {
						return false
					}
				}
			case in.Op >= 0x52 && in.Op <= 0x5f:
				f := p.GetFieldByID(in.RefIdx)
				if f == nil || f.ClassName != c.ClassName {
					return false
				}
				// Only the constructor may mutate its own fields.
				if in.Op >= 0x59 && m.Name != "<init>" {
					return false
				}
			case in.Op == 0x70:
				ref := p.GetMethodByID(in.RefIdx)
				if m.Name != "<init>" || ref == nil || ref.ClassName != "Ljava/lang/Object;" || ref.MethodName != "<init>" || len(ref.Parameters) != 0 {
					return false
				}
			default:
				return false
			}
		}
		last := insns[len(insns)-1].Op
		if last < 0x0e || last > 0x11 {
			return false
		}
	}
	return true
}
