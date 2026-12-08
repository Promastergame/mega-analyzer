package pipeline

import (
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

// The synthetic plaintext pass has no new source site. If a known network
// context was already detected in the source (including a folded call), retain
// that located record instead of adding an unlocated copy to Finding filters.
// Recovered strings, decoder proofs and distinct original source sites remain
// intact. Only this pass's equivalent inventory rows are removed.
func dedupeRescannedNetworkContext(analysis *types.FileAnalysis, before, referencesBefore int) {
	type matchKey struct {
		category types.Category
		rule     string
		value    string
		file     string
	}
	keyFor := func(m types.Match) (matchKey, bool) {
		if m.Category != types.CategoryNetwork || m.Metadata["finding_kind"] != "inventory" || m.Metadata["network_role"] != networkrefs.ExternalIPLookupRole ||
			m.Metadata["rule_id"] != "network.external_ip_lookup" || m.EvidenceType != "address_inventory" || m.Score != 0 || m.IsCritical || m.Pattern == "" {
			return matchKey{}, false
		}
		return matchKey{m.Category, m.Metadata["rule_id"], m.Pattern, firstNonEmpty(m.File, analysis.Path)}, true
	}
	seen := make(map[matchKey]bool)
	for _, m := range analysis.Matches[:before] {
		if key, ok := keyFor(m); ok {
			seen[key] = true
		}
	}
	kept := analysis.Matches[:before]
	for _, m := range analysis.Matches[before:] {
		if key, ok := keyFor(m); ok && m.Line == 0 {
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		kept = append(kept, m)
	}
	analysis.Matches = kept

	type referenceKey struct{ value, role, source string }
	references := make(map[referenceKey]bool)
	for _, ref := range analysis.NetworkReferences[:referencesBefore] {
		references[referenceKey{ref.URL, ref.Role, ref.Source}] = true
	}
	keptRefs := analysis.NetworkReferences[:referencesBefore]
	for _, ref := range analysis.NetworkReferences[referencesBefore:] {
		key := referenceKey{ref.URL, ref.Role, ref.Source}
		if ref.Line == 0 && ref.Role == networkrefs.ExternalIPLookupRole && ref.Source == "Known network context" && !ref.Recovered {
			if references[key] {
				continue
			}
			references[key] = true
		}
		keptRefs = append(keptRefs, ref)
	}
	analysis.NetworkReferences = keptRefs
}
