package report

import (
	"path"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

type filterLogRow struct {
	finding types.ClassifiedFinding
	pattern string
	library string
	abis    []string
}

// The filter log includes suppressed records, so it cannot be rebuilt from
// canonical retained findings. Apply the same library/rule identity to its
// presentation without modifying the underlying classification or evidence.
func nativeFilterLogRows(items []types.ClassifiedFinding) []filterLogRow {
	var rows []filterLogRow
	seen := make(map[string]int)
	for _, cf := range items {
		if cf.Original == nil {
			continue
		}
		m := cf.Original
		row := filterLogRow{finding: cf, pattern: m.Pattern}
		family, abi := types.AndroidLibraryABI(m.File)
		rule := m.Metadata["rule_id"]
		if abi != "" && (strings.HasPrefix(rule, "native.") || m.Category == types.CategoryNative || m.Category == types.CategorySuspiciousNativePayload || m.NativeABIObservationKey(m.File) != "") {
			if rule == "" {
				rule = string(m.Category) + "\x00" + m.Pattern
			}
			sdk := ""
			if cf.SDKInfo != nil {
				sdk = cf.SDKInfo.Name + "\x00" + cf.SDKInfo.Category
			}
			key := strings.Join([]string{family, rule, string(cf.Verdict), cf.SuppressionReason, sdk}, "\x00")
			if index, exists := seen[key]; exists {
				if !slices.Contains(rows[index].abis, abi) {
					rows[index].abis = append(rows[index].abis, abi)
				}
				continue
			}
			seen[key] = len(rows)
			row.library, row.abis = path.Base(family), []string{abi}
		}
		rows = append(rows, row)
	}
	for i := range rows {
		if rows[i].library != "" {
			slices.Sort(rows[i].abis)
			rows[i].pattern += " · " + rows[i].library + " (" + strings.Join(rows[i].abis, ", ") + ")"
		}
	}
	return rows
}
