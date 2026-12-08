package report

import (
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/finding"
)

func displayEvidence(items []finding.Evidence) []finding.Evidence {
	result := slices.Clone(items)
	for i := range result {
		if result[i].Preview != "" {
			result[i].Snippet = result[i].Preview
		}
	}
	return result
}

// Keep every ABI location in the machine-readable findings, while displaying
// equivalent evidence text once in HTML/Markdown cards.
func nativeDisplayEvidence(items []finding.Evidence, label string) []finding.Evidence {
	seen := make(map[[2]string]int)
	result := make([]finding.Evidence, 0, len(items))
	items = slices.Clone(items)
	// Prefer arm64-v8a offsets independent of extractor scheduling. Stable
	// sorting preserves the scanner's path/reference priority within each ABI.
	slices.SortStableFunc(items, func(a, b finding.Evidence) int {
		_, aa := finding.NativeLibraryABI(a.Location.File)
		_, bb := finding.NativeLibraryABI(b.Location.File)
		return strings.Compare(aa, bb)
	})
	var descriptionOrder [][]string
	var descriptionABIs []map[string][]string
	for _, item := range items {
		key := [2]string{item.Type, item.Snippet}
		index, ok := seen[key]
		if !ok {
			index = len(result)
			seen[key] = index
			row := item
			if row.Preview != "" {
				row.Snippet = row.Preview
			}
			row.Location.File = label
			if item.Type == "native_context_string" {
				_, abi := finding.NativeLibraryABI(item.Location.File)
				if abi != "" {
					row.Description = abi + ": " + row.Description
				}
			}
			result = append(result, row)
			descriptionOrder = append(descriptionOrder, nil)
			descriptionABIs = append(descriptionABIs, make(map[string][]string))
		}
		// Contextual rows group by the full source string, not byte offsets.
		// The raw finding keeps the offsets and evidence for every ABI.
		if item.Type == "native_context_string" {
			continue
		}
		if _, exists := descriptionABIs[index][item.Description]; !exists {
			descriptionOrder[index] = append(descriptionOrder[index], item.Description)
		}
		_, abi := finding.NativeLibraryABI(item.Location.File)
		if abi != "" && !slices.Contains(descriptionABIs[index][item.Description], abi) {
			descriptionABIs[index][item.Description] = append(descriptionABIs[index][item.Description], abi)
		} else if _, exists := descriptionABIs[index][item.Description]; !exists {
			descriptionABIs[index][item.Description] = nil
		}
	}
	for i := range result {
		if result[i].Type == "native_context_string" {
			continue
		}
		var descriptions []string
		for _, desc := range descriptionOrder[i] {
			if len(descriptionOrder[i]) > 1 && len(descriptionABIs[i][desc]) > 0 {
				desc = strings.Join(descriptionABIs[i][desc], ", ") + ": " + desc
			}
			descriptions = append(descriptions, desc)
		}
		result[i].Description = strings.Join(descriptions, "\n")
	}
	return result
}
