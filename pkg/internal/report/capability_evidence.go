package report

import (
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// capabilitySourceScope distinguishes a code owner from APIs merely named
// by that code. SDK observations still appear in the main findings inventory.
func capabilitySourceScope(r *types.AnalysisResult, loc finding.Location, pkg string) (sdk, app bool) {
	file := r.Files[reportSourcePath(loc.File)]
	class := loc.Class
	if file != nil && file.SmaliClass != nil && file.SmaliClass.Name != "" {
		class = file.SmaliClass.Name
	}
	if class == "" {
		canonical := canonicalNetworkSource(file, reportSourcePath(loc.File))
		if strings.HasSuffix(canonical, ".smali") {
			class = strings.TrimSuffix(strings.TrimPrefix(canonical, "smali/"), ".smali")
		}
	}
	class = strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(class, "L"), ";"), "/", ".")
	for _, prefix := range []string{"androidx.", "android.support.", "com.google.android.gms.", "com.google.firebase."} {
		if strings.HasPrefix(class, prefix) {
			return true, false
		}
	}
	if file != nil && !file.IsAppCode && (file.IsLibrary || file.SmaliClass != nil && file.SmaliClass.IsLibrary) {
		return true, false
	}
	code := file != nil && file.SmaliClass != nil || strings.HasSuffix(strings.ToLower(loc.File), ".smali")
	return false, code && (file != nil && file.IsAppCode || pkg != "" && strings.HasPrefix(class, pkg+"."))
}

func capabilityAppEvidence(r *types.AnalysisResult, item finding.Finding, pkg string) (finding.Finding, bool) {
	out := item
	out.Locations, out.Evidence = nil, nil
	sdkWitness, appWitness := false, false
	keep := func(loc finding.Location) bool {
		sdk, app := capabilitySourceScope(r, loc, pkg)
		sdkWitness = sdkWitness || sdk
		appWitness = appWitness || app || !sdk && strings.HasSuffix(strings.ToLower(loc.File), ".smali")
		return !sdk
	}
	for _, loc := range item.Locations {
		if keep(loc) {
			out.Locations = append(out.Locations, loc)
		}
	}
	for _, ev := range item.Evidence {
		if keep(ev.Location) {
			out.Evidence = append(out.Evidence, ev)
		}
	}
	// A permission or an unattributed note alongside an SDK code witness
	// is not independent evidence of application-owned behavior.
	return out, !sdkWitness || appWitness
}

type weakCapabilitySignal struct {
	rule, site string
}

type weakCapabilityCells [5]map[string][]weakCapabilitySignal

func capabilityCorroboration(r *types.AnalysisResult, item finding.Finding, pkg string) []weakCapabilitySignal {
	rule := strings.ToLower(strings.TrimSpace(item.RuleID))
	if family, ok := strings.CutPrefix(rule, "legacy."); ok {
		// Legacy pattern variants use one detector family with hashed suffixes.
		family, _, _ = strings.Cut(family, ".")
		rule = "legacy." + family
	}
	if rule == "" {
		return nil
	}
	var signals []weakCapabilitySignal
	add := func(loc finding.Location) {
		_, app := capabilitySourceScope(r, loc, pkg)
		if !app || loc.File == "" {
			return
		}
		// A rule repeated at different lines in the same source is not
		// corroboration. Require distinct rule families AND source sites.
		site := normalizePath(reportSourcePath(loc.File))
		signals = append(signals, weakCapabilitySignal{rule, site})
	}
	for _, loc := range item.Locations {
		add(loc)
	}
	for _, ev := range item.Evidence {
		add(ev.Location)
	}
	return signals
}

func (cells *weakCapabilityCells) corroborates(col int, label string, signals []weakCapabilitySignal) bool {
	if len(signals) == 0 {
		return false
	}
	if cells[col] == nil {
		cells[col] = make(map[string][]weakCapabilitySignal)
	}
	prior := cells[col][label]
	for _, signal := range signals {
		for _, other := range prior {
			if signal.rule != other.rule && signal.site != other.site {
				return true
			}
		}
	}
	// Until we find a pair, every retained witness shares a rule or
	// a site. Two distinct representatives are enough to test that axis.
	for _, signal := range signals {
		if len(prior) == 2 {
			break
		}
		if len(prior) == 0 || signal != prior[0] {
			prior = append(prior, signal)
		}
	}
	cells[col][label] = prior
	return false
}
