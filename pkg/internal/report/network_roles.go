package report

import (
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
	"net/url"
	"slices"
	"strings"
)

func sortedReportPaths(r *types.AnalysisResult) []string {
	paths := make([]string, 0, len(r.Files))
	for path := range r.Files {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	return paths
}

type hostRole struct {
	role     string
	evidence []string
}

func buildHostRoleIndex(r *types.AnalysisResult) map[string]hostRole {
	out := map[string]hostRole{}
	for host, role := range networkrefs.BuildHostRoleIndex(r) {
		out[host] = hostRole{role: role.Role, evidence: role.Evidence}
	}
	if r == nil {
		return out
	}
	configURLs := map[string]map[string]bool{}
	for _, path := range sortedReportPaths(r) {
		file := r.Files[path]
		if file == nil {
			continue
		}
		for _, ref := range file.NetworkReferences {
			if ref.Source == "Static URL argument context" && ref.Role != "" && len(ref.RoleEvidence) > 0 {
				// Body compaction preserves an existing call-site proof. The
				// shared index above already read it; treating its saved copy
				// as a new configuration-field witness invents extra evidence.
				continue
			}
			refRole := networkrefs.RecoveredReferenceRole(ref)
			if refRole == "" {
				continue
			}
			u, err := url.Parse(ref.URL)
			if err != nil || u.Hostname() == "" {
				continue
			}
			host := strings.ToLower(u.Hostname())
			if configURLs[path] == nil {
				configURLs[path] = map[string]bool{}
			}
			configURLs[path][ref.URL] = true
			if u.Scheme == "ws" || u.Scheme == "wss" {
				refRole = "Configuration endpoint candidate"
			}
			role := out[host]
			// An independently traced request takes precedence over a web-page
			// field. An endpoint field also prevents reference-only exclusion.
			if role.role == "" || isNonTransportReferenceRole(role.role) && !isNonTransportReferenceRole(refRole) {
				role.role = refRole
			}
			proof := normalizePath(path) + " · " + ref.Source + " (static reference; runtime request unverified)"
			if !slices.Contains(role.evidence, proof) {
				role.evidence = append(role.evidence, proof)
			}
			out[host] = role
		}
	}
	// Config-field roles cannot classify every occurrence of the same host.
	// Keep independently attributed URL references outside the known field.
	// Flattened recovered strings from that JSON are not independent evidence.
	for _, path := range sortedReportPaths(r) {
		file := r.Files[path]
		if file == nil {
			continue
		}
		for _, ref := range file.NetworkReferences {
			if configURLs[path][ref.URL] || ref.Role != "" {
				continue
			}
			u, err := url.Parse(ref.URL)
			if err != nil || u.Hostname() == "" {
				continue
			}
			host := strings.ToLower(u.Hostname())
			role := out[host]
			if role.role == "Web reference from configuration" {
				role.role = "Multiple references; transport use unresolved"
				role.evidence = append(role.evidence, normalizePath(path)+" · independent URL reference outside the attributed configuration field")
				out[host] = role
			}
		}
	}
	return out
}
