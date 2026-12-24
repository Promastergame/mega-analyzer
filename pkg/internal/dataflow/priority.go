package dataflow

import "strings"

func classPriority(class string, config Config) int {
	if rank, ok := config.PriorityClasses[normalizeClassDescriptor(class)]; ok {
		return rank
	}
	if config.AppPackage != "" && strings.HasPrefix(class, "L"+strings.ReplaceAll(config.AppPackage, ".", "/")+"/") {
		return 3
	}
	return 4
}

const deferredSDKRank = 5

func methodPriority(method methodData, config Config) int {
	rank := classPriority(method.Class, config)
	// SDK provenance (DeferredPaths) beats every proximity rank: being
	// declared in a merged manifest or called by app code does not make
	// a vendored SDK sink app coverage. DeferredPaths only ever holds
	// known/fingerprinted SDK files, never app-package classes.
	if config.DeferredPaths[method.Path] {
		return deferredSDKRank
	}
	return rank
}

// Provenance controls scheduling, not safety. Keep direct external-input to
// non-log sink candidates even when a package was fingerprinted as SDK.
func directSecurityBoundary(method methodData, exported ...map[string]struct{}) bool {
	source := len(entryPointTaints(method, exported...)) > 0
	sink := false
	for _, line := range method.Body {
		call, ok := parseInvoke(strings.TrimSpace(line))
		if !ok {
			continue
		}
		if _, ok := sourceFor(call.signature); ok {
			source = true
		}
		for _, model := range sinksFor(call.signature) {
			if model.category != "log_data_exposure" {
				sink = true
			}
		}
	}
	return source && sink
}
