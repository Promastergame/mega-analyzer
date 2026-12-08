package apkloader

import "strings"

// Retain transform-shaped methods which can be low-scoring wrappers around a
// decoder in another DEX. Ownership grants no execution permission: the pure
// evaluator still checks every reachable instruction and concrete argument.
func (p *DEXParser) ownStringCryptoHelpers(class *ClassDef, remainingMethods, remainingUnits int) []OwnedDEXMethod {
	var out []OwnedDEXMethod
	if remainingMethods <= 0 || remainingUnits <= 0 {
		return nil
	}
	all := append(append([]*EncodedMethod(nil), class.DirectMethods...), class.VirtualMethods...)
	cryptoClass := false
	byteTransformClass := false
	for _, method := range all {
		if method == nil {
			continue
		}
		if method.ReturnType == "Ljava/lang/String;" || method.ReturnType == "[B" || method.ReturnType == "[C" {
			for _, parameter := range method.Parameters {
				if parameter == "[B" || parameter == "[C" {
					byteTransformClass = true
				}
			}
		}
		code := method.EnsureCode()
		if code == nil || len(code.Insns) > 4096 {
			continue
		}
		for _, raw := range DecodeMethodIR(code.Insns, nil) {
			if raw.IsInvoke() && raw.RefIdx < uint32(len(p.methods)) {
				ref := p.methods[raw.RefIdx]
				if ref != nil && strings.HasPrefix(ref.ClassName, "Ljavax/crypto/") {
					cryptoClass = true
				}
			}
		}
	}
	for _, method := range all {
		if len(out) >= remainingMethods || remainingUnits <= 0 {
			break
		}
		if method == nil {
			continue
		}
		byteInput := false
		concreteParams := true
		for _, parameter := range method.Parameters {
			switch parameter {
			case "[B", "[C":
				byteInput = true
			case "Ljava/lang/String;", "I", "B", "C", "S", "Z":
			default:
				concreteParams = false
			}
		}
		if !concreteParams || len(method.Parameters) > 8 {
			continue
		}
		selected := cryptoClass || byteInput && (method.ReturnType == "Ljava/lang/String;" || method.ReturnType == "[B" || method.ReturnType == "[C") || byteTransformClass && method.Name == "<init>" && len(method.Parameters) == 0
		if !selected {
			continue
		}
		code := method.EnsureCode()
		if code == nil || len(code.Insns) == 0 || len(code.Insns) > 4096 {
			continue
		}
		if len(code.Insns) > remainingUnits {
			continue
		}
		out = append(out, p.ownDEXMethod(method, code, DecodeMethodIR(code.Insns, nil), 0, []string{"string-crypto-helper"}))
		remainingUnits -= len(code.Insns)
	}
	return out
}
