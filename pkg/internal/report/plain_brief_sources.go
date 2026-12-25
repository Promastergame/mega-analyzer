package report

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/finding"
)

const plainBriefSourceLimit = 5

type briefCandidate struct {
	source   briefSource
	rule     string
	rank     int
	priority int
}

// Show independent findings before supporting inventory. Loader references
// corroborated in the same binary and unresolved manifest components also
// explain coverage gaps, even when their individual observations are INFO.
func prioritizeBriefSources(items []TypedFindingView, supporting []briefSource, lang Language) []briefSource {
	candidates, nativeLoaders := nativeLoaderBriefSources(items, lang)
	for _, item := range items {
		// Capabilities/protections observations (incl. crack points)
		// belong to their own section, not the Overview evidence list.
		if item.Kind == "hardening" || strings.HasPrefix(strings.TrimSpace(item.Title), "Crack point [") {
			continue
		}
		rank := severityDisplayRank(item.Severity)
		if rank < severityDisplayRank("medium") || rank == severityDisplayRank("medium") && item.Kind == "inventory" {
			continue
		}
		if rank == severityDisplayRank("medium") && coveredLoaderReference(item, nativeLoaders) {
			continue
		}
		for _, ev := range item.EvidenceItems {
			if ev.Location.File == "" {
				continue
			}
			detail, priority := item.Title, 0
			if item.Kind == "malware" && rank >= severityDisplayRank("high") {
				priority = 3
			}
			if item.RuleID == "android.manifest.phantom_components" {
				priority = 1
				// This is overview relevance, not a change to finding severity.
				// Explain missing code before filling the overview with generic
				// hardening/capability observations.
				rank = max(rank, severityDisplayRank("high"))
				if count, err := strconv.Atoi(strings.SplitN(ev.Snippet, " ", 2)[0]); err == nil && count > 0 {
					detail = fmt.Sprintf(lang.pick("%d manifest components have no definition in the analyzed DEX", "%d компонентов манифеста без реализации в проанализированном DEX"), count)
				}
			}
			label := lang.pick("Evidence", "Основание")
			if item.Kind == string(finding.KindVulnerability) {
				label = lang.pick("Vulnerability", "Уязвимость")
			}
			candidates = append(candidates, briefCandidate{briefSource{label, detail, ev.Location}, item.RuleID, rank, priority})
			break
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].rank != candidates[j].rank {
			return candidates[i].rank > candidates[j].rank
		}
		return candidates[i].priority > candidates[j].priority
	})
	var sources []briefSource
	seenRules := make(map[string]bool)
	for _, item := range candidates {
		if len(sources) == plainBriefSourceLimit {
			break
		}
		rule := strings.ToLower(strings.TrimSpace(item.rule))
		if rule == "" || seenRules[rule] {
			continue
		}
		sources = append(sources, item.source)
		seenRules[rule] = true
	}
	for _, source := range supporting {
		if len(sources) == plainBriefSourceLimit {
			break
		}
		if source.Location.File == "" {
			continue
		}
		if nativeLoaders[source.Location.File] {
			continue // the combined source already describes this binary
		}
		duplicate := false
		for _, existing := range sources {
			if existing.Detail == source.Detail && existing.Location == source.Location {
				duplicate = true
				break
			}
		}
		if !duplicate {
			sources = append(sources, source)
		}
	}
	return sources
}

func briefSourceEvidence(item TypedFindingView) []finding.Evidence {
	if item.sourceEvidence != nil {
		return item.sourceEvidence
	}
	if len(item.ABIs) > 0 {
		return nil // a prebuilt display view cannot prove a concrete ABI
	}
	return item.EvidenceItems
}

func loaderReferenceRule(rule string) bool {
	return strings.HasPrefix(rule, "legacy.dynamic_load.") || strings.HasPrefix(rule, "legacy.suspicious_native_payload.")
}

func nativeLoaderConstituent(rule string) bool {
	switch rule {
	case "native.import-mprotect", "native.dynamic-code-mprotect", "native.entropy-high", "native.elf-section-entropy-measurement":
		return true
	}
	return loaderReferenceRule(rule)
}

func coveredLoaderReference(item TypedFindingView, files map[string]bool) bool {
	if !nativeLoaderConstituent(item.RuleID) {
		return false
	}
	evidence := briefSourceEvidence(item)
	if len(evidence) == 0 {
		return false
	}
	for _, ev := range evidence {
		if !files[ev.Location.File] {
			return false
		}
	}
	return true
}

func isEngineRuntimeLibrary(file string) bool {
	lower := strings.ToLower(strings.ReplaceAll(file, "\\", "/"))
	return strings.Contains(lower, "libunity.so") || strings.Contains(lower, "libil2cpp.so")
}

// Only combine retained references from the same file. Entropy or mprotect
// alone is routine native inventory and does not earn an overview slot.
func nativeLoaderBriefSources(items []TypedFindingView, lang Language) ([]briefCandidate, map[string]bool) {
	type references struct {
		loader  finding.Evidence
		api     string
		protect bool
		entropy bool
		rank    int
	}
	byFile := make(map[string]*references)
	for _, item := range items {
		for _, ev := range briefSourceEvidence(item) {
			file := ev.Location.File
			if file == "" {
				continue
			}
			ref := byFile[file]
			if ref == nil {
				ref = &references{}
				byFile[file] = ref
			}
			switch item.RuleID {
			case "native.import-mprotect", "native.dynamic-code-mprotect":
				ref.protect = true
			case "native.entropy-high", "native.elf-section-entropy-measurement":
				ref.entropy = true
			}
			if loaderReferenceRule(item.RuleID) || strings.HasPrefix(item.RuleID, "native.") {
				for _, api := range []string{"InMemoryDexClassLoader", "DexClassLoader"} {
					if strings.Contains(ev.Snippet, api) && (ref.api == "" || api == "InMemoryDexClassLoader") {
						ref.loader, ref.api = ev, api
						break
					}
				}
			}
			if nativeLoaderConstituent(item.RuleID) {
				ref.rank = max(ref.rank, severityDisplayRank(item.Severity))
			}
		}
	}
	var candidates []briefCandidate
	combined := make(map[string]bool)
	var files []string
	for file := range byFile {
		files = append(files, file)
	}
	sort.Strings(files)
	for _, file := range files {
		ref := byFile[file]
		if ref.api == "" || !(ref.api == "InMemoryDexClassLoader" || ref.protect && ref.entropy) || ref.rank >= severityDisplayRank("high") {
			continue
		}
		// UnityPlayer legitimately references InMemoryDexClassLoader from
		// libunity.so (plugin/dex loading is part of the engine runtime).
		// A lone loader-name string in an engine library earns no Overview
		// slot; corroborated protect+entropy evidence still would.
		if isEngineRuntimeLibrary(file) && ref.api == "InMemoryDexClassLoader" && !(ref.protect && ref.entropy) {
			continue
		}
		detail := ref.api + lang.pick(" reference; execution unverified", ": ссылка на API; выполнение не подтверждено")
		if ref.protect && ref.entropy {
			detail = ref.api + lang.pick(" + mprotect + high entropy in the same binary; execution unverified", " + mprotect + высокая энтропия в одной библиотеке; выполнение не подтверждено")
		}
		family, _ := finding.NativeLibraryABI(file)
		if family == "" {
			family = file
		}
		candidates = append(candidates, briefCandidate{
			source: briefSource{lang.pick("Loader references", "Признаки загрузчика"), detail, ref.loader.Location},
			rule:   "overview.loader:" + family, rank: severityDisplayRank("high"), priority: 2,
		})
		combined[file] = true
	}
	return candidates, combined
}
