package trackers

import (
	"context"
	"regexp"
	"strings"
	"time"

	"mega-analyzer/pkg/internal/apkloader"
)

const generatedNamespaceReason = "SDK namespace appears in generated-looking classes; SDK identity is unverified"

var generatedClassName = regexp.MustCompile(`^[A-Z][A-Za-z]+[0-9]{2,}$`)
var generatedMethodName = regexp.MustCompile(`^(compute|parse|encode|decode|resolve|transform|process|handle|convert|validate|execute|build|create|update|calculate|format|check|run|apply|map|filter|dispatch)[0-9]+$`)

// A DEX string pool also contains package allowlists, method references and
// unrelated text. Only class definitions can establish a bundled SDK.
func (idx *matcherIndex) scanDEX(file string, data []byte) {
	if len(idx.patternAC.SearchWithPositions(bytesStringView(data))) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	parsed, err := apkloader.ParseDEXLazy(ctx, data)
	if err != nil {
		idx.scanText(file, data, "DEX could not be parsed; namespace strings do not establish an installed SDK")
		return
	}
	defer parsed.Close()
	classes := parsed.GetClasses()
	generated := make(map[string]bool)
	for _, class := range classes {
		if looksGeneratedClass(class) {
			generated[class.ClassName] = true
		}
	}
	for _, class := range classes {
		reason := ""
		parent := strings.TrimSuffix(class.ClassName, "$Companion;") + ";"
		if generated[class.ClassName] || looksGeneratedDEXCompanion(class) || strings.HasSuffix(class.ClassName, "$Companion;") && generated[parent] {
			reason = generatedNamespaceReason
		}
		idx.scanText(file+"!/"+class.ClassName, []byte(class.ClassName), reason)
	}
}

// This is an uncertainty guard, not a claim that a class is harmless. Preserve
// its namespace evidence, but avoid scoring it as an identified SDK solely
// from the package selected by a code generator.
func looksGeneratedClass(class *apkloader.ClassDef) bool {
	if class == nil {
		return false
	}
	tag, version := false, false
	for _, field := range class.StaticFields {
		tag = tag || field.Name == "TAG" && field.TypeName == "Ljava/lang/String;"
		version = version || field.Name == "VERSION" && field.TypeName == "I"
	}
	methods := make([]generatedMethodShape, 0, len(class.VirtualMethods))
	for _, method := range class.VirtualMethods {
		if method == nil {
			return false
		}
		methods = append(methods, generatedMethodShape{method.Name, strings.Join(method.Parameters, ""), method.ReturnType})
	}
	return generatedNamespaceShape(class.ClassName, class.SuperClass, len(class.Interfaces), tag, version, methods)
}

type generatedMethodShape struct{ name, params, result string }

func shortGeneratedClassName(name string) string {
	name = strings.TrimSuffix(name, ";")
	return name[strings.LastIndex(name, "/")+1:]
}

func generatedNamespaceShape(name, super string, interfaces int, tag, version bool, virtual []generatedMethodShape) bool {
	if super != "Ljava/lang/Object;" || interfaces != 0 || !tag || !version || len(virtual) == 0 ||
		!generatedClassName.MatchString(shortGeneratedClassName(name)) {
		return false
	}
	for _, method := range virtual {
		if method.params != "" || method.result != "I" || !generatedMethodName.MatchString(method.name) {
			return false
		}
	}
	return true
}

func generatedCompanionShape(name, super string, interfaces, fields int, methods []generatedMethodShape) bool {
	parent, companion := strings.CutSuffix(name, "$Companion;")
	if !companion || super != "Ljava/lang/Object;" || interfaces != 0 || fields != 0 || len(methods) == 0 || len(methods) > 2 ||
		!generatedClassName.MatchString(shortGeneratedClassName(parent)) {
		return false
	}
	for _, method := range methods {
		if method.name != "<init>" || method.result != "V" ||
			(method.params != "" && method.params != "Lkotlin/jvm/internal/DefaultConstructorMarker;") {
			return false
		}
	}
	return true
}

func looksGeneratedDEXCompanion(class *apkloader.ClassDef) bool {
	if class == nil || len(class.VirtualMethods) != 0 {
		return false
	}
	methods := make([]generatedMethodShape, 0, len(class.DirectMethods))
	for _, method := range class.DirectMethods {
		if method == nil {
			return false
		}
		methods = append(methods, generatedMethodShape{method.Name, strings.Join(method.Parameters, ""), method.ReturnType})
	}
	return generatedCompanionShape(class.ClassName, class.SuperClass, len(class.Interfaces), len(class.StaticFields)+len(class.InstanceFields), methods)
}
