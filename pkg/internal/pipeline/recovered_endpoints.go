package pipeline

import (
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

// recoveredEndpointFindings inventories concrete endpoint candidates from
// recovered code and retained static calculations. A URL calculation, including
// a prefix or a configuration default, does not establish its runtime selection
// or a C2/exfiltration channel.
func recoveredEndpointFindings(result *types.AnalysisResult) []finding.Finding {
	if result == nil || len(result.Files) == 0 {
		return nil
	}
	type hit struct {
		url     string
		files   []string
		sources []finding.Location
		proofs  []finding.Evidence
	}
	byURL := make(map[string]*hit)
	paths := make([]string, 0, len(result.Files))
	for path := range result.Files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		fa := result.Files[path]
		if fa == nil || !fa.IsAppCode || !isRecoveredContainerPath(path) {
			continue
		}
		contextURLs := map[string]bool{}
		endpointURLs := map[string]bool{}
		for _, ref := range fa.NetworkReferences {
			role := networkrefs.RecoveredReferenceRole(ref)
			switch role {
			case "Web reference from configuration", "Static asset reference", "Decoy / Lure Target", "Store / Reference", "Generic web reference":
				contextURLs[ref.URL] = true
			case "Configuration endpoint candidate", "C2 / Exfil candidate", "Network endpoint":
				endpointURLs[ref.URL] = true
			}
		}
		addCandidate := func(candidate string, line int, proof string) {
			if !strings.Contains(strings.ToLower(candidate), "http://") &&
				!strings.Contains(strings.ToLower(candidate), "https://") {
				return
			}
			endpoint := trimEndpointCandidate(candidate)
			if endpoint == "" {
				return
			}
			if contextURLs[endpoint] && !endpointURLs[endpoint] {
				return
			}
			// Decryption provides provenance, not a C2 verdict. Public service
			// homepages, diagnostic URLs, address discovery and resolver/local
			// infrastructure remain contextual inventory in the recovered stage.
			if omit, role := networkrefs.ReferenceContext(endpoint, fa.IsLibrary && !fa.IsAppCode); omit || role != "" {
				return
			}
			if networkrefs.IsLicenseReference(endpoint, path) {
				return
			}
			h := byURL[endpoint]
			if h == nil {
				h = &hit{url: endpoint}
				byURL[endpoint] = h
			}
			class := classNameFromRecoveredPath(path)
			if len(h.files) < 4 && !slices.Contains(h.files, class) {
				h.files = append(h.files, class)
			}
			loc := finding.Location{File: path, Line: line, Class: class}
			if len(h.sources) < 4 && !slices.Contains(h.sources, loc) {
				h.sources = append(h.sources, loc)
			}
			if proof != "" && len(h.proofs) < 4 && !slices.ContainsFunc(h.proofs, func(prior finding.Evidence) bool {
				return prior.Location == loc && prior.Snippet == proof
			}) {
				h.proofs = append(h.proofs, finding.NewEvidence("recovered_endpoint_provenance", "Static calculation provenance; runtime selection unverified", proof, loc))
			}
		}
		// Prefix/default candidates can be intentionally retained as typed
		// references without generating another legacy detector match. Consume
		// those exact URL facts directly, retaining the original limitation.
		for _, ref := range fa.NetworkReferences {
			if ref.Recovered && endpointURLs[ref.URL] {
				addCandidate(ref.URL, ref.Line, ref.Source)
			}
		}
		for _, m := range fa.Matches {
			addCandidate(firstNonEmpty(m.Pattern, m.Text), m.Line, "")
		}
	}
	if len(byURL) == 0 {
		return nil
	}
	urls := make([]string, 0, len(byURL))
	roles := networkrefs.BuildHostRoleIndex(result)
	for u := range byURL {
		urls = append(urls, u)
	}
	sort.Slice(urls, func(i, j int) bool {
		priority := func(raw string) int {
			u, err := url.Parse(raw)
			if err != nil {
				return 0
			}
			role := roles[strings.ToLower(u.Hostname())].Role
			if strings.Contains(role, "C2 / Exfil") {
				return 0
			}
			if strings.Contains(role, "Decoy / Lure") {
				return 2
			}
			return 1
		}
		pi, pj := priority(urls[i]), priority(urls[j])
		if pi != pj {
			return pi < pj
		}
		return urls[i] < urls[j]
	})
	const maxListed = 8
	listed := urls
	rest := 0
	if len(urls) > maxListed {
		listed, rest = urls[:maxListed], len(urls)-maxListed
	}
	var evidence []string
	for _, u := range listed {
		h := byURL[u]
		evidence = append(evidence, fmt.Sprintf("%s — referenced by %s", u, strings.Join(h.files, ", ")))
	}
	description := fmt.Sprintf(
		"The offline-recovered stage contains %d external endpoint candidate(s): %s. These references are extracted from recovered code; a constant alone does not establish a runtime connection or a C2/exfiltration channel. Known public homepages, diagnostics, external-IP lookup services and resolver/local addresses are retained separately as context references.",
		len(urls), strings.Join(listed, ", "))
	if rest > 0 {
		description += fmt.Sprintf(" And %d more.", rest)
	}
	// Location.File must be a real code file, not the URL itself: the report's
	// "Files to inspect" takes basename(file), so a URL here landed in the
	// file-name column. The URL stays in the evidence entries below.
	locFile := listed[0]
	if h := byURL[listed[0]]; len(h.sources) > 0 {
		locFile = h.sources[0].File
	}
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: "recovered.stage_endpoints", Detector: "recovered_code_ioc", Kind: finding.KindMalware,
		Category: "network_indicators", Title: "External endpoint candidates in recovered stage",
		Description: description, Severity: "high", Confidence: 0.85,
		EvidenceType: "recovered_endpoint", Evidence: strings.Join(evidence, "; "),
		Location: finding.Location{File: locFile},
	})
	for _, u := range urls {
		h := byURL[u]
		loc := finding.Location{File: "recovered_code"}
		if len(h.sources) > 0 {
			loc = h.sources[0]
		}
		item.Evidence = append(item.Evidence, finding.NewEvidence("recovered_endpoint", "Endpoint referenced by recovered code", u, loc))
		item.Evidence = append(item.Evidence, h.proofs...)
	}
	item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
		Limitations: []string{"A constant URL does not prove the request was ever issued; it is an IOC for matching, not a traffic record."}}
	return []finding.Finding{item}
}

// trimEndpointCandidate extracts the URL portion from a match value that may
// carry surrounding text.
func trimEndpointCandidate(s string) string {
	lower := strings.ToLower(s)
	idx := strings.Index(lower, "https://")
	if idx < 0 {
		idx = strings.Index(lower, "http://")
	}
	if idx < 0 {
		return ""
	}
	end := len(s)
	for i := idx; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\'' || c == ' ' || c == '<' || c == '>' || c == ')' {
			end = i
			break
		}
	}
	raw := strings.TrimSpace(s[idx:end])
	raw = strings.TrimRight(raw, ".,;:")
	if u, err := url.Parse(raw); err != nil || u.Host == "" {
		return ""
	}
	return raw
}

// classNameFromRecoveredPath turns "assets/x (staged-stream-recovered)#code/
// com/shell/a/InstallStatsReporter.smali" into "com.shell.a.InstallStatsReporter".
func classNameFromRecoveredPath(path string) string {
	idx := strings.LastIndex(path, "#code/")
	if idx < 0 {
		return filepath.Base(path)
	}
	tail := strings.TrimSuffix(path[idx+len("#code/"):], ".smali")
	return strings.ReplaceAll(strings.Trim(tail, "L;"), "/", ".")
}
