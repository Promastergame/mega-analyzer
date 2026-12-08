package main

import (
	"path/filepath"
	"strings"

	"mega-analyzer/pkg/internal/manifestaudit"
	"mega-analyzer/pkg/internal/types"
)

// A manifest sidecar keeps its complete issue inventory. Project its dialer
// issue into the combined findings only if the precise pipeline finding does
// not already cover every code on this receiver in the same outer manifest.
func manifestDialerCodeCoveredByNative(result *types.AnalysisResult, issue manifestaudit.Issue) bool {
	if result == nil || issue.ID != "manifest.secret_dialer_code" || strings.TrimSpace(issue.Component) == "" {
		return false
	}
	codes := manifestDialerCodes(issue.Payload)
	if len(codes) == 0 {
		return false
	}
	component := manifestComponentIdentity(result.AppPackage, issue.Component)
	covered := make(map[string]bool, len(codes))
	for _, item := range result.Findings {
		if item.RuleID != issue.ID {
			continue
		}
		for _, ev := range item.Evidence {
			if ev.Type != "manifest_secret_dialer_code" || !isOuterManifestSource(result.TargetDir, ev.Location.File) ||
				manifestComponentIdentity(result.AppPackage, ev.Location.Class) != component {
				continue
			}
			for _, code := range manifestDialerCodes(ev.Snippet) {
				covered[code] = true
			}
		}
	}
	for _, code := range codes {
		if !covered[code] {
			return false
		}
	}
	return true
}

func manifestDialerCodes(value string) []string {
	var codes []string
	for _, token := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t' }) {
		code, ok := strings.CutPrefix(token, "*#*#")
		if !ok {
			continue
		}
		code, ok = strings.CutSuffix(code, "#*#*")
		if !ok || code == "" || strings.IndexFunc(code, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			continue
		}
		codes = append(codes, token)
	}
	return codes
}

func manifestComponentIdentity(pkg, component string) string {
	component = strings.TrimSpace(component)
	if strings.HasPrefix(component, "L") && strings.HasSuffix(component, ";") {
		component = component[1 : len(component)-1]
	}
	component = strings.ReplaceAll(component, "/", ".")
	if pkg == "" || component == "" {
		return component
	}
	if strings.HasPrefix(component, ".") {
		return pkg + component
	}
	if !strings.Contains(component, ".") {
		return pkg + "." + component
	}
	return component
}

func isOuterManifestSource(target, source string) bool {
	if source == "" {
		return false
	}
	source = filepath.Clean(source)
	if filepath.IsAbs(source) {
		var err error
		source, err = filepath.Rel(target, source)
		if err != nil {
			return false
		}
	}
	return filepath.ToSlash(source) == "AndroidManifest.xml"
}
