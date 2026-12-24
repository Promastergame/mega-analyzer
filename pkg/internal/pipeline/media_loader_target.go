package pipeline

import (
	"fmt"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Inspect the recovered index before empty classes are dropped from the report.
// An ordinary class loader, a media signature or an unrelated DEX alone is
// insufficient: the literal operand of the outer loader must name a class
// actually defined in the verified shard reconstruction.
func (p *Pipeline) recordMediaLoaderTargets(index *embeddedCodeIndex) {
	var parts []string
	for _, artifact := range p.result.CodeRecovery.Artifacts {
		if artifact.Depth != 1 || artifact.Kind != "dex" || artifact.SHA256 != index.hash || artifact.Status != "verified" ||
			artifact.SourceProofKind != "static_code_reconstruction" ||
			!strings.HasPrefix(artifact.Metadata["algorithm"], "natural numeric-order shard concatenation;") {
			continue
		}
		parts = types.RecoveredAssetSourcePaths(artifact.Metadata["source_path"])
		break
	}
	if len(parts) < 2 {
		return
	}
	for _, part := range parts {
		if !strings.HasPrefix(part, "assets/") || classifyFile(part) != types.FileTypeMedia {
			return
		}
	}
	definitions := make(map[string]string, len(index.classes))
	for _, unit := range index.classes {
		name := devicePostClass(unit.class.Name)
		definitions[name] = index.source + "#code/" + strings.ReplaceAll(name, ".", "/") + ".smali"
	}
	// Pick one reproducible, source-backed lookup per recovered image.
	paths := make([]string, 0)
	outerClasses := make(map[string]bool)
	for key, file := range p.result.Files {
		if file != nil && file.IsAppCode && !file.IsLibrary && file.SmaliClass != nil && !strings.Contains(key, "#code/") {
			paths = append(paths, key)
			outerClasses[devicePostClass(file.SmaliClass.Name)] = true
		}
	}
	sort.Strings(paths)
	var observation *types.Match
	for _, key := range paths {
		file := p.result.Files[key]
		for i := range file.SmaliClass.Methods {
			method := &file.SmaliClass.Methods[i]
			for _, call := range method.Invokes {
				if devicePostClass(call.Class) != "dalvik.system.DexClassLoader" || call.Method != "loadClass" ||
					call.Params != "Ljava/lang/String;" || call.ReturnType != "Ljava/lang/Class;" {
					continue
				}
				target := devicePostStringArg(method, call)
				definition, ok := definitions[target]
				if !ok || target == "" || outerClasses[target] || call.Line <= 0 {
					continue
				}
				loc := finding.Location{File: file.Path, Line: call.Line, Class: file.SmaliClass.Name, Method: method.Name}
				desc := fmt.Sprintf("A verified DEX spans %d media-named assets and defines the class named in the outer loadClass call.", len(parts))
				match := newMatch(types.CategoryDynamicLoad, loc.File, loc.Line, desc, target, false)
				match.ClassName, match.MethodName = loc.Class, loc.Method
				match.Metadata = map[string]string{"rule_id": finding.RuleMediaLoaderTarget, "finding_kind": "inventory", "detector": "embedded_code", "title": "Loader target inside media fragments"}
				shards := finding.NewEvidence("media_shards", "Media fragments and SHA-256 of the reconstructed DEX", fmt.Sprintf("%d fragments · SHA-256 %s", len(parts), index.hash), finding.Location{File: parts[0]})
				shards.Count = len(parts)
				match.Evidence = []finding.Evidence{
					finding.NewEvidence("loader_target", "Literal class name passed to DexClassLoader.loadClass", target, loc),
					finding.NewEvidence("recovered_class", "Class definition in the verified DEX", target, finding.Location{File: definition, Class: target}),
					shards,
				}
				match.Explanation = &finding.Explanation{Status: "needs_context", Summary: desc,
					Limitations: []string{"A matching class definition establishes a specific loading target. Runtime resolution, successful execution and the effects of additional modules remain unverified."}}
				chain := tracePayloadInvocation(method, &call)
				instance, instantiated := mediaLoaderInstantiation(method, call)
				if chain != nil {
					instance, instantiated = *chain.instance, true
				}
				if instantiated {
					match.Category, match.Severity, match.Score = types.CategoryMalware, types.SeverityMedium, 40
					match.Scored.Confidence = 0.9
					match.Metadata["finding_kind"] = string(finding.KindMalware)
					match.Metadata["title"] = "Dropper indicators: disguised DEX and class instantiation"
					match.Context += " The loader result is the receiver of Class.newInstance in the same method."
					match.Explanation.Status = "candidate"
					match.Explanation.Summary = match.Context
					match.Explanation.Limitations = []string{"The code shows a dropper-like loading sequence. Successful execution, payload behavior and attribution to a malware family remain unverified."}
					instanceLoc := loc
					instanceLoc.Line = instance.Line
					match.Evidence = append(match.Evidence, finding.NewEvidence("loader_instantiation", "Class.newInstance uses the result of loadClass", instance.Raw, instanceLoc))
					if chain != nil {
						match.Severity, match.Score = types.SeverityHigh, 70
						match.Metadata["title"] = "Reflective invocation of a class from a disguised DEX"
						match.Explanation.Summary = "The application loads a class defined in a DEX reconstructed from media fragments and invokes a method on an instance of that class."
						match.Context = match.Explanation.Summary
						// The target and instantiation are already recorded above.
						match.Evidence = append(match.Evidence, chain.evidence(loc)[2:]...)
						p.result.RuleMatches = append(p.result.RuleMatches, match)
						return
					}
				}
				if observation == nil || (instantiated && observation.Severity != types.SeverityMedium) {
					observation = &match
				}
			}
		}
	}
	if observation != nil {
		p.result.RuleMatches = append(p.result.RuleMatches, *observation)
	}
}

func mediaLoaderInstantiation(method *types.SmaliMethod, load types.Invoke) (types.Invoke, bool) {
	for _, call := range method.Invokes {
		if devicePostClass(call.Class) != "java.lang.Class" || call.Method != "newInstance" || call.Params != "" ||
			call.ReturnType != "Ljava/lang/Object;" || len(call.Registers) != 1 || call.Line <= load.Line {
			continue
		}
		if call.Registers[0] == directInvokeResultRegister(method, load, call) {
			return call, true
		}
	}
	return types.Invoke{}, false
}
