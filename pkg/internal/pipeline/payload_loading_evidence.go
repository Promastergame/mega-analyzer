package pipeline

import (
	"fmt"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Enrichment records concrete reflection operations where a loader rule already
// matched. These are additional static facts, not evidence of a network origin,
// runtime execution or malicious purpose of the loaded class.
func enrichRuntimePayloadEvidence(result *types.AnalysisResult, items []finding.Finding) {
	for i := range items {
		item := &items[i]
		if item.RuleID != "dropper_reflection_loading" || len(item.Locations) == 0 || hasPayloadInvocation(item.Evidence) {
			continue
		}
		for _, location := range item.Locations {
			file := result.Files[location.File]
			if file == nil || file.SmaliClass == nil {
				continue
			}
			for j := range file.SmaliClass.Methods {
				method := &file.SmaliClass.Methods[j]
				if location.Method != "" && method.Name != location.Method {
					continue
				}
				var loader, loadClass, instance, invoke *types.Invoke
				for k := range method.Invokes {
					call := &method.Invokes[k]
					class := devicePostClass(call.Class)
					switch {
					case class == "dalvik.system.DexClassLoader" && call.Method == "<init>":
						loader = call
					case (class == "dalvik.system.DexClassLoader" || class == "java.lang.ClassLoader") && call.Method == "loadClass":
						loadClass = call
					case class == "java.lang.Class" && call.Method == "newInstance":
						instance = call
					case class == "java.lang.reflect.Method" && call.Method == "invoke":
						invoke = call
					}
				}
				if loader == nil || loadClass == nil || instance == nil || invoke == nil ||
					!(loader.Line < loadClass.Line && loadClass.Line < instance.Line && instance.Line < invoke.Line) {
					continue
				}
				target := devicePostStringArg(method, *loadClass)
				if target == "" || strings.ContainsAny(target, "\n\r") {
					continue
				}
				for _, call := range []*types.Invoke{loadClass, instance, invoke} {
					loc := finding.Location{File: location.File, Line: call.Line, Class: file.SmaliClass.Name, Method: method.Name}
					item.Evidence = append(item.Evidence, finding.NewEvidence("payload_loading_api", "Concrete operation in the loader method; object/argument flow and runtime execution require verification.", call.Raw, loc))
					item.Locations = append(item.Locations, loc)
				}
				if item.Explanation == nil {
					item.Explanation = &finding.Explanation{Status: "heuristic", Summary: item.Description}
				} else {
					copy := *item.Explanation
					copy.Conditions = append([]string(nil), copy.Conditions...)
					copy.Limitations = append([]string(nil), copy.Limitations...)
					item.Explanation = &copy
				}
				item.Explanation.Conditions = append(item.Explanation.Conditions,
					fmt.Sprintf("The same method contains DexClassLoader construction, loadClass with literal target %q, Class.newInstance and Method.invoke in source order. These API operations are established; connected object flow and invocation success remain unverified.", target))
				item.Explanation.Limitations = append(item.Explanation.Limitations,
					"These concrete class-loading/reflection operations do not establish a downloaded origin, execution of a particular lifecycle method or malicious payload purpose.")
				break
			}
			break
		}
	}
}
