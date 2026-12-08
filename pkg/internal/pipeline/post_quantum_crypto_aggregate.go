package pipeline

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const maxPostQuantumReferenceExamples = 8

type postQuantumObservationKey struct {
	ruleID  string
	library string
}

type postQuantumObservationRef struct {
	path  string
	index int
	match types.Match
}

// aggregatePostQuantumCryptoObservations collapses repeated per-call PQC API
// references into one informational inventory row per algorithm and provider.
// This keeps vendored BouncyCastle implementation calls from dominating raw
// finding lists and the file map, while retaining a bounded set of examples.
func aggregatePostQuantumCryptoObservations(result *types.AnalysisResult) int {
	if result == nil || len(result.Files) == 0 {
		return 0
	}
	paths := make([]string, 0, len(result.Files))
	for path := range result.Files {
		paths = append(paths, path)
	}
	sort.Strings(paths)

	groups := make(map[postQuantumObservationKey][]postQuantumObservationRef)
	for _, path := range paths {
		file := result.Files[path]
		if file == nil {
			continue
		}
		for i, match := range file.Matches {
			if !isPostQuantumCryptoInventory(match) {
				continue
			}
			library := strings.TrimSpace(match.Metadata["pqc_library"])
			if library == "" {
				library = postQuantumCryptoLibrary(match.Pattern)
			}
			key := postQuantumObservationKey{ruleID: match.Metadata["rule_id"], library: library}
			groups[key] = append(groups[key], postQuantumObservationRef{path: path, index: i, match: match})
		}
	}
	if len(groups) == 0 {
		return 0
	}

	firstByKey := make(map[postQuantumObservationKey]postQuantumObservationRef, len(groups))
	summaryByFirst := make(map[string]types.Match, len(groups))
	for key, refs := range groups {
		sort.Slice(refs, func(i, j int) bool {
			if refs[i].path != refs[j].path {
				return refs[i].path < refs[j].path
			}
			if refs[i].match.Line != refs[j].match.Line {
				return refs[i].match.Line < refs[j].match.Line
			}
			return refs[i].index < refs[j].index
		})
		first := refs[0]
		firstByKey[key] = first

		occurrences := 0
		evidence := make([]finding.Evidence, 0, maxPostQuantumReferenceExamples)
		seenEvidence := make(map[string]struct{}, maxPostQuantumReferenceExamples)
		for _, ref := range refs {
			occurrences += postQuantumReferenceOccurrences(ref.match)
			if len(evidence) >= maxPostQuantumReferenceExamples {
				continue
			}
			for _, item := range postQuantumReferenceEvidence(ref.match, key.library) {
				identity := item.Location.File + "\x00" + strconv.Itoa(item.Location.Line) + "\x00" + item.Snippet
				if _, exists := seenEvidence[identity]; exists {
					continue
				}
				seenEvidence[identity] = struct{}{}
				evidence = append(evidence, item)
				if len(evidence) >= maxPostQuantumReferenceExamples {
					break
				}
			}
		}
		if occurrences < 1 {
			occurrences = 1
		}

		family := postQuantumFamilyLabel(key.ruleID)
		title := fmt.Sprintf("Post-quantum API inventory: %s · %s", family, key.library)
		description := fmt.Sprintf("%s API references for %s were aggregated from %d call sites. This is a static library/API inventory; app-level reachability, execution and protocol negotiation are not established.", key.library, family, occurrences)
		match := first.match
		match.Text = title
		match.Pattern = title
		match.Context = description
		if len(evidence) > 0 {
			match.ResolvedContext = evidence[0].Snippet
			match.Evidence = evidence
		}
		match.EvidenceType = "pqc_api_reference_summary"
		match.Metadata = cloneStringMap(match.Metadata)
		match.Metadata["pqc_library"] = key.library
		match.Metadata["pqc_reference_count"] = strconv.Itoa(occurrences)
		match.Metadata["pqc_aggregated"] = "true"
		match.Metadata["title"] = title
		match.ReasonForSeverity = description
		match.Explanation = &finding.Explanation{Status: "observation", Summary: description,
			Limitations: []string{"Library or API references do not prove that app code calls the algorithm, that the code executes, or that a network protocol negotiates it."},
			NextChecks:  []string{"Trace an application-owned call site into key generation, encapsulation, signing or verification, then check protocol negotiation."}}
		summaryByFirst[postQuantumObservationRefID(first)] = match
	}

	removed := 0
	for _, path := range paths {
		file := result.Files[path]
		if file == nil {
			continue
		}
		kept := make([]types.Match, 0, len(file.Matches))
		for i, match := range file.Matches {
			if !isPostQuantumCryptoInventory(match) {
				kept = append(kept, match)
				continue
			}
			library := strings.TrimSpace(match.Metadata["pqc_library"])
			if library == "" {
				library = postQuantumCryptoLibrary(match.Pattern)
			}
			key := postQuantumObservationKey{ruleID: match.Metadata["rule_id"], library: library}
			first, ok := firstByKey[key]
			if !ok {
				kept = append(kept, match)
				continue
			}
			ref := postQuantumObservationRef{path: path, index: i}
			if ref.path == first.path && ref.index == first.index {
				kept = append(kept, summaryByFirst[postQuantumObservationRefID(first)])
			} else {
				removed++
			}
		}
		file.Matches = kept
	}

	if removed > 0 {
		if result.Stats.TotalMatches >= removed {
			result.Stats.TotalMatches -= removed
		} else {
			result.Stats.TotalMatches = 0
		}
		if result.MatchesByCategory != nil {
			count := result.MatchesByCategory[types.CategoryCryptoObservation]
			if count >= removed {
				result.MatchesByCategory[types.CategoryCryptoObservation] = count - removed
			} else {
				result.MatchesByCategory[types.CategoryCryptoObservation] = 0
			}
		}
	}
	return removed
}

func postQuantumObservationRefID(ref postQuantumObservationRef) string {
	return ref.path + "\x00" + strconv.Itoa(ref.index)
}

func isPostQuantumCryptoInventory(match types.Match) bool {
	return match.Category == types.CategoryCryptoObservation &&
		match.Metadata["finding_kind"] == "inventory" &&
		match.Metadata["detector"] == "vuln_crypto" &&
		strings.HasPrefix(match.Metadata["rule_id"], "android.crypto.post_quantum.")
}

func postQuantumReferenceOccurrences(match types.Match) int {
	if count, err := strconv.Atoi(match.Metadata["pqc_reference_count"]); err == nil && count > 0 {
		return count
	}
	return 1
}

func postQuantumReferenceEvidence(match types.Match, library string) []finding.Evidence {
	if len(match.Evidence) > 0 {
		return match.Evidence
	}
	snippet := strings.TrimSpace(match.ResolvedContext)
	if snippet == "" {
		snippet = strings.TrimSpace(match.Pattern)
	}
	if snippet == "" {
		snippet = strings.TrimSpace(match.Text)
	}
	if snippet == "" {
		snippet = library + " post-quantum API reference"
	}
	return []finding.Evidence{finding.NewEvidence("pqc_api_reference", "Static post-quantum API reference", snippet,
		finding.Location{File: match.File, Line: match.Line, Class: match.ClassName, Method: match.MethodName})}
}

func postQuantumFamilyLabel(ruleID string) string {
	for _, family := range postQuantumFamilies {
		if ruleID == "android.crypto.post_quantum."+family.id {
			return family.label
		}
	}
	return "post-quantum cryptography"
}

func cloneStringMap(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src)+4)
	for key, value := range src {
		dst[key] = value
	}
	return dst
}
