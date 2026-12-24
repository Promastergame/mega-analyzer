package main

import (
	"strings"

	"mega-analyzer/pkg/internal/nsc"
)

// prepareNSCSidecarPaths keeps disposable extraction directories out of the
// persisted report and artifact provenance. A cache can refer to an earlier
// extraction, so use its own target before replacing the display label.
func prepareNSCSidecarPaths(rep *nsc.Report, target, originalAPKPath string) {
	if rep == nil {
		return
	}
	rep.Source = relativeNSCSidecarSource(rep.Target, rep.Source)
	rep.Source = relativeNSCSidecarSource(target, rep.Source)
	rep.Target = sidecarTarget(target, originalAPKPath, "")
}

func relativeNSCSidecarSource(root, source string) string {
	root = strings.TrimRight(strings.ReplaceAll(root, `\`, "/"), "/")
	source = strings.ReplaceAll(source, `\`, "/")
	if root != "" && len(source) > len(root) && source[len(root)] == '/' && strings.EqualFold(source[:len(root)], root) {
		return source[len(root)+1:]
	}
	return source
}
