package pipeline

import (
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

// A file-scoped combo consumes only its APK's permissions, component names
// and SDK policy. Sibling DEX files share their parent's manifest; an embedded
// APK creates a new boundary even when the outer container has no real code.
func fileScopedManifestContexts(result *types.AnalysisResult, fallbackPermissions []string) (map[string]*rules.ConditionContext, map[string]string) {
	owners := recoveredManifestOwners(result)
	outer := newSourceRuleContext()
	if !appendManifestRuleSources(outer, result) {
		// Callers without manifest sources may provide permissions explicitly.
		// A known empty outer manifest must never inherit nested permissions.
		for _, permission := range fallbackPermissions {
			addRuleSource(outer, "permission", permission, rules.EvidenceSource{File: "AndroidManifest.xml", Snippet: permission})
		}
	}
	contexts := map[string]*rules.ConditionContext{"outer": outer}
	var paths []string
	for path, file := range result.Files {
		if file != nil && isAndroidManifestPath(path) {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	for _, path := range paths {
		file := result.Files[path]
		source := canonicalArtifactPath(result.TargetDir, path)
		if source != "AndroidManifest.xml" && !strings.HasSuffix(source, "!/AndroidManifest.xml") {
			continue
		}
		scope := manifestReachabilityScope(source, file, owners)
		ctx := contexts[scope]
		if ctx == nil {
			ctx = newSourceRuleContext()
			contexts[scope] = ctx
		}
		appendRecoveredManifestRuleSources(ctx, source, file)
	}
	// Recovery describes the container relationship and remains available to
	// dropper combos in each known stage. It does not import another APK's
	// permissions or SDK policy.
	recovery := newSourceRuleContext()
	appendPayloadRecoveryFacts(recovery, result)
	for _, ctx := range contexts {
		for fact, source := range recovery.Sources["fact"] {
			addRuleSource(ctx, "fact", fact, source)
		}
	}
	return contexts, owners
}
