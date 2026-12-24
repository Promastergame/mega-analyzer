package pipeline

import (
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// A combination rule's first textual API witness may be an unused helper.
// Keep it as evidence, but expose an independently retained reachable call
// matching the same condition in the same APK. This is call reachability,
// never evidence that the source's data reaches the sink's argument.
func linkReachableRuleWitness(r *types.AnalysisResult, item *finding.Finding) {
	if len(item.Provenance) == 0 {
		return
	}
	owners := recoveredManifestOwners(r)
	files := map[string]bool{}
	for key := range r.StaticReachability.MethodPaths {
		if file, _, ok := strings.Cut(key, "\x00"); ok {
			files[file] = true
		}
	}
	paths := make([]string, 0, len(files))
	for file := range files {
		paths = append(paths, file)
	}
	slices.Sort(paths)
	var added bool
	for _, ev := range slices.Clone(item.Evidence) {
		if ev.Type != "rule_api_call" {
			continue
		}
		expected, ok := strings.CutPrefix(ev.Description, "Matched api_call: ")
		if !ok || expected == "" {
			continue
		}
		f := r.Files[ev.Location.File]
		if f == nil || f.SmaliClass == nil {
			continue
		}
		var originalReachable bool
		for i := range f.SmaliClass.Methods {
			m := &f.SmaliClass.Methods[i]
			if reachLocationMethod(ev.Location, m) && len(r.StaticReachability.MethodPaths[reachKey(ev.Location.File, m)]) > 0 {
				originalReachable = true
				break
			}
		}
		if originalReachable {
			continue
		}
		originalScope := manifestReachabilityScope(ev.Location.File, f, owners)
		originalCall, hasOriginalCall := parseCryptoInvoke(ev.Snippet)
		found := false
		for _, path := range paths {
			candidate := r.Files[path]
			if candidate == nil || candidate.SmaliClass == nil || candidate.IsLibrary && !candidate.IsAppCode || manifestReachabilityScope(path, candidate, owners) != originalScope {
				continue
			}
			for i := range candidate.SmaliClass.Methods {
				m := &candidate.SmaliClass.Methods[i]
				if len(r.StaticReachability.MethodPaths[reachKey(path, m)]) == 0 {
					continue
				}
				for _, call := range m.Invokes {
					if !strings.Contains(call.FullSignature(), expected) {
						continue
					}
					// A broad class condition must not substitute a harmless getter
					// for the original sensitive API when its concrete call is known.
					if hasOriginalCall && (serviceClassDescriptor(call.Class) != serviceClassDescriptor(originalCall.classDesc) || call.Method != originalCall.method) {
						continue
					}
					loc := finding.Location{File: path, Line: call.Line, Class: candidate.SmaliClass.Name, Method: m.Name}
					witness := finding.NewEvidence(ev.Type, ev.Description, call.Raw, loc)
					if witness.Snippet == "" {
						witness = finding.NewEvidence(ev.Type, ev.Description, call.FullSignature(), loc)
					}
					duplicate := slices.ContainsFunc(item.Evidence, func(x finding.Evidence) bool {
						return x.Type == witness.Type && x.Description == witness.Description && x.Location == loc
					})
					if !duplicate {
						item.Evidence = append(item.Evidence, witness)
						if !slices.Contains(item.Locations, loc) {
							item.Locations = append(item.Locations, loc)
						}
						added = true
					}
					found = true
					break
				}
				if found {
					break
				}
			}
			if found {
				break
			}
		}
	}
	if added && item.Explanation != nil {
		limit := "A reachable call matching the same API condition was found in the same APK; the original helper witness is retained. This establishes call reachability, not a source-to-sink data flow."
		if !slices.Contains(item.Explanation.Limitations, limit) {
			item.Explanation.Limitations = append(item.Explanation.Limitations, limit)
		}
	}
}
