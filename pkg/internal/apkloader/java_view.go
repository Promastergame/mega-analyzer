package apkloader

// Java view: structural pseudocode per class, emitted next to smali during
// decode so any editor (including the external apk-editor) can show method
// bodies as Java instead of a bare skeleton. Smali stays authoritative:
// the header says so, and unrecoverable sections keep explicit markers.

import (
	"fmt"
	"strings"
)

// GenerateJavaClass renders one class as Java-like pseudocode.
func GenerateJavaClass(class *ClassDef, parser *DEXParser) string {
	var b strings.Builder
	fmt.Fprintf(&b, "// Decompiled by Mega-Analyzer (structural pseudocode).\n")
	fmt.Fprintf(&b, "// Smali is authoritative; words like /* missing */ mark uncertainty.\n")
	if pkg := javaPackage(class.ClassName); pkg != "" {
		fmt.Fprintf(&b, "package %s;\n\n", pkg)
	}
	// Only modifiers shared by Java and DEX belong in declarations (not
	// synthetic, constructor, bridge, etc.).
	kind, relation := "class", " implements "
	if class.AccessFlags&0x0200 != 0 {
		kind, relation = "interface", " extends "
	}
	fmt.Fprintf(&b, "%s%s %s", accessFlagsToSmali(class.AccessFlags&0x0401), kind, javaSimpleName(class.ClassName))
	if kind == "class" && class.SuperClass != "" && class.SuperClass != "Ljava/lang/Object;" {
		b.WriteString(" extends " + javaType(class.SuperClass))
	}
	for _, iface := range class.Interfaces {
		b.WriteString(relation + javaType(iface))
		relation = ", "
	}
	b.WriteString(" {\n")
	for _, f := range class.StaticFields {
		fmt.Fprintf(&b, "    %s%s %s%s;\n", fieldAccessFlagsToSmali(f.AccessFlags&0x00df), javaType(f.TypeName), f.Name, smaliFieldInitializerSuffix(f, nil))
	}
	for _, f := range class.InstanceFields {
		fmt.Fprintf(&b, "    %s%s %s;\n", fieldAccessFlagsToSmali(f.AccessFlags&0x00df), javaType(f.TypeName), f.Name)
	}
	if len(class.StaticFields)+len(class.InstanceFields) > 0 {
		b.WriteByte('\n')
	}
	for _, m := range class.DirectMethods {
		b.WriteString(indentJavaMethod(generateJavaMethod(class, m, parser)))
	}
	for _, m := range class.VirtualMethods {
		b.WriteString(indentJavaMethod(generateJavaMethod(class, m, parser)))
	}
	b.WriteString("}\n")
	return b.String()
}

func indentJavaMethod(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if line == "" {
			b.WriteByte('\n')
			continue
		}
		b.WriteString("    ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func generateJavaMethod(class *ClassDef, m *EncodedMethod, parser *DEXParser) string {
	sig := javaMethodSignature(class, m)
	code := parser.GetMethodCode(m)
	if code == nil {
		return "// abstract or native\n" + sig + ";\n"
	}
	raw := DecodeMethodIR(code.Insns, nil)
	// MIR keeps no opcode for conversions, so their types come from the raw
	// instructions.
	var conversions map[uint32]javaCast
	for i := range raw {
		if conversion, ok := javaConversion(raw[i].Op); ok {
			if conversions == nil {
				conversions = make(map[uint32]javaCast)
			}
			conversions[raw[i].Offset] = conversion
		}
	}
	mir := LowerMethodToMIR(raw, code)
	cfg := BuildCFGWithHandlers(mir.Insns, code)
	cfg.ComputeDominance()
	cfg.DetectLoops()
	psig := &MethodSignature{
		ClassName:     class.ClassName,
		MethodName:    m.Name,
		ReturnType:    TypeInfo{BaseType: javaType(m.ReturnType)},
		IsStatic:      m.AccessFlags&accStatic != 0,
		IsConstructor: m.Name == "<init>",
	}
	gen := NewPseudocodeGenerator(cfg, nil, nil, nil, nil, psig)
	gen.dex, gen.invokeArgs, gen.conversions = parser, mir.InvokeArgs, conversions
	gen.addLine(sig + " {")
	gen.Indent++
	gen.bindJavaParameters(m, code, mir.Insns)
	gen.generateMethodBody()
	return gen.sb.String()
}

// Incoming arguments occupy the last InsSize words, including the receiver.
// Leave an explicit copy when Dalvik reuses a parameter slot for a local:
// a permanent alias would produce assignments like `this = ...`.
func (pg *PseudocodeGenerator) bindJavaParameters(m *EncodedMethod, code *CodeItem, insns []MIRInsn) {
	if code.RegistersSize < code.InsSize || int(code.InsSize) != paramRegisterCount(m) || code.RegistersSize > 32768 {
		return
	}
	if pg.MethodSignature == nil {
		return
	}
	written := make(map[int16]bool)
	for i := range insns {
		// check-cast leaves its register untouched.
		if insns[i].Dst >= 0 && insns[i].Kind != MIR_CHECK_CAST {
			written[insns[i].Dst] = true
		}
	}
	bind := func(reg int16, name string) {
		if written[reg] {
			pg.addLinef("v%d = %s;", reg, name)
		} else {
			pg.RecoveredNames[reg] = name
		}
	}
	reg := int16(code.RegistersSize - code.InsSize)
	if !pg.MethodSignature.IsStatic {
		bind(reg, "this")
		pg.thisReg = reg
		reg++
	}
	for i, desc := range m.Parameters {
		bind(reg, fmt.Sprintf("arg%d", i))
		reg += int16(descriptorWordWidth(desc))
	}
}

func javaMethodSignature(class *ClassDef, m *EncodedMethod) string {
	if m.Name == "<clinit>" {
		return "static"
	}
	var b strings.Builder
	b.WriteString(accessFlagsToSmali(m.AccessFlags & 0x0d3f))
	if m.Name == "<init>" {
		b.WriteString(javaSimpleName(class.ClassName))
	} else {
		b.WriteString(javaType(m.ReturnType))
		b.WriteByte(' ')
		b.WriteString(m.Name)
	}
	b.WriteByte('(')
	for i, p := range m.Parameters {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s arg%d", javaType(p), i)
	}
	b.WriteByte(')')
	return b.String()
}

// javaPackage extracts the dotted package from a descriptor.
func javaPackage(desc string) string {
	t := strings.TrimPrefix(desc, "L")
	t = strings.TrimSuffix(t, ";")
	if i := strings.LastIndex(t, "/"); i >= 0 {
		return strings.ReplaceAll(t[:i], "/", ".")
	}
	return ""
}

// javaSimpleName extracts the class short name ($ kept, idiomatic for Java).
func javaSimpleName(desc string) string {
	t := strings.TrimPrefix(desc, "L")
	t = strings.TrimSuffix(t, ";")
	if i := strings.LastIndex(t, "/"); i >= 0 {
		t = t[i+1:]
	}
	return t
}

// javaType maps a type descriptor to a Java-ish type name.
func javaType(desc string) string {
	depth := 0
	for depth < len(desc) && desc[depth] == '[' {
		depth++
	}
	base := desc[depth:]
	var name string
	switch base {
	case "V":
		name = "void"
	case "Z":
		name = "boolean"
	case "B":
		name = "byte"
	case "S":
		name = "short"
	case "C":
		name = "char"
	case "I":
		name = "int"
	case "J":
		name = "long"
	case "F":
		name = "float"
	case "D":
		name = "double"
	default:
		name = javaSimpleName(base)
		if name == "" {
			name = "Object"
		}
	}
	for i := 0; i < depth; i++ {
		name += "[]"
	}
	return name
}
