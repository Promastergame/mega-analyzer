package pipeline

import (
	"context"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/analyzer"
	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/dataflow"
	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/manifestaudit"

	"mega-analyzer/pkg/internal/contentcache"
	"mega-analyzer/pkg/internal/types"
	"mega-analyzer/pkg/logger"
)

type dataFlowCacheAdapter struct {
	cache *contentcache.PipelineCache
}

// Cached summaries include label bits and modeled API propagation.
const dataFlowSummaryVersion = "clipboard-flow-v1:"

func (a dataFlowCacheAdapter) Get(signature string, body []string) ([]byte, bool) {
	return a.cache.GetMethodTaintData(dataFlowSummaryVersion+signature, body)
}

func (a dataFlowCacheAdapter) Put(signature string, body []string, data []byte) {
	a.cache.PutMethodTaintData(dataFlowSummaryVersion+signature, body, data)
}

func (p *Pipeline) runDataFlow(ctx context.Context) {
	// The program is filled here, from the classes the scan recorded, instead
	// of being held in its normalized form for the whole post-processing.
	p.loadDataFlow()
	// Budget priority and entry-point labels need manifest context: the app
	// package is sliced before libraries, and only effectively exported
	// components are called IPC entry points.
	manifestComponents, exportedComponents := p.manifestComponentSets()
	manifestComponentsByScope := p.manifestComponentSetsByScope()
	// Seed conservatively across every retained APK manifest. Scope-specific
	// private-component classification below keeps the final context precise;
	// an outer APK must not erase exported callbacks from a recovered APK.
	seedComponents, seedExported := unionDataFlowManifestSets(manifestComponents, exportedComponents, manifestComponentsByScope)
	if p.dataFlow != nil {
		if p.result.AppPackage != "" {
			p.dataFlow.SetAppPackage(p.result.AppPackage)
		}
		if seedExported != nil {
			p.dataFlow.SetExportedComponents(seedExported)
			p.dataFlow.SetManifestComponents(seedComponents)
		}
	}
	view := types.AnalysisResult{TargetDir: p.result.TargetDir, AppPackage: p.result.AppPackage, Files: make(map[string]*types.FileAnalysis, len(p.result.Files)+len(p.androidCodeIndex))}
	for path, file := range p.androidCodeIndex {
		view.Files[path] = file
	}
	for path, file := range p.result.Files {
		view.Files[path] = file
	}
	priorities := manifestClassPriorities(&view)
	// Include scoped manifest declarations and inherited lifecycle callbacks,
	// even if the class never produced a report row.
	for class := range seedComponents {
		descriptor := "L" + serviceClassDescriptor(class) + ";"
		if _, ranked := priorities[descriptor]; !ranked {
			priorities[descriptor] = 0
		}
	}
	p.dataFlow.SetPriorityClasses(priorities)
	deferredPaths := make(map[string]bool)
	ownership := p.filter
	if ownership == nil {
		ownership = filter.NewFilter()
	}
	appPrefix := strings.ReplaceAll(p.result.AppPackage, ".", "/") + "/"
	// Manifest/call proximity (ranks 0-2) must not disqualify SDK
	// provenance: a manifest-merged SDK activity, or an SDK class two
	// hops from an app activity, is still vendored code whose own sinks
	// belong behind app coverage. Only the app package itself is exempt.
	for path, file := range view.Files {
		if file == nil || file.SmaliClass == nil {
			continue
		}
		class := serviceClassDescriptor(file.SmaliClass.Name)
		if p.result.AppPackage != "" && strings.HasPrefix(class, appPrefix) {
			continue
		}
		known := file.IsLibrary && !file.IsAppCode || ownership.ClassifyForPipeline(filter.CanonicalSmaliPath(path)).IsLibrary
		if !known && minifiedGMSArtifact(file, p.result.AppPackage, nil) == "" {
			continue
		}
		// Known and class-locally fingerprinted SDKs are scheduled later.
		// Neither provenance signal is permission to remove their bodies.
		for _, key := range []string{path, file.Path} {
			if key != "" {
				deferredPaths[key] = true
			}
		}
	}
	p.dataFlow.SetDeferredPaths(deferredPaths)
	analysis := p.dataFlow.Analyze(ctx)
	var privateProviders, privateReceivers map[string]bool
	if manifest := retainedAPKManifest(p.result); manifest != nil {
		privateProviders = explicitlyPrivateComponents(manifest.Package, manifest.Providers)
		privateReceivers = explicitlyPrivateComponents(manifest.Package, manifest.Receivers)
	}
	p.result.DataFlows = make([]types.DataFlowFinding, 0, len(analysis.Findings))
	p.result.DataFlowObservations = make([]types.DataFlowFinding, 0, len(analysis.Observations))
	allFlows := append(append([]dataflow.Finding(nil), analysis.Findings...), analysis.Observations...)
	installerPath := reflectiveInstallerLocation(p.result)
	for _, item := range allFlows {
		path := make([]types.DataFlowStep, len(item.Path))
		for i, step := range item.Path {
			path[i] = types.DataFlowStep{File: step.File, Method: step.Method, Type: step.Type, Line: step.Line}
		}
		converted := types.DataFlowFinding{
			Source: item.Source, Sink: item.Sink, Category: item.Category,
			ExploitChain: item.ExploitChain,
			Label:        uint64(item.Label), Severity: item.Severity, Confidence: item.Confidence,
			Location: types.SourceLocation{File: item.Location.File, Line: item.Location.Line, Method: item.Location.Method},
			Path:     path,
		}
		if sdkOnlyUnresolvedDataFlow(converted, deferredPaths) {
			// Class-hierarchy dispatch can join unrelated implementations of
			// framework interfaces in two vendored SDKs. Keep its diagnostic
			// path without presenting that hypothetical join as an app defect.
			converted.InputContext = "sdk_unresolved_dispatch"
			converted.Severity = "info"
			p.result.DataFlowObservations = append(p.result.DataFlowObservations, converted)
			continue
		}
		components, exported := componentSetsForDataFlow(p.result, converted, manifestComponentsByScope, manifestComponents, exportedComponents)
		converted.InputContext = privateDataFlowContext(converted, p.result.Files, privateProviders, privateReceivers, exported, components)
		if converted.InputContext == "" {
			converted.InputContext = installerDataFlowContext(converted, p.result, installerPath)
		}
		if converted.InputContext != "" {
			converted.Severity = "info"
		}
		if item.Category == "untrusted_log_input" || (item.Category == "intent_redirection" && item.Severity == "info") {
			p.result.DataFlowObservations = append(p.result.DataFlowObservations, converted)
		} else {
			p.result.DataFlows = append(p.result.DataFlows, converted)
		}
	}
	p.result.DataFlowStats = types.DataFlowStats{
		IncompatibleCastFlowsPruned: analysis.Stats.IncompatibleCastFlowsPruned,
		SliceSteps:                  analysis.Stats.SliceSteps,
		SliceLimitReached:           analysis.Stats.SliceLimitReached,
		SliceTimeLimitReached:       analysis.Stats.SliceTimeLimitReached,
		SliceTimeLimitPhase:         analysis.Stats.SliceTimeLimitPhase,
		Cancelled:                   analysis.Stats.Cancelled,
		SinksVisited:                analysis.Stats.SinksVisited,
		SlicesTruncated:             analysis.Stats.SlicesTruncated,
		DeferredSlicesTruncated:     analysis.Stats.DeferredSlicesTruncated,
		CFGMethods:                  analysis.Stats.CFGMethods,
		CFGNodes:                    analysis.Stats.CFGNodes,
		CFGEdges:                    analysis.Stats.CFGEdges,
		CFGIncompleteMethods:        analysis.Stats.CFGIncompleteMethods,
		ReachingDefinitionSteps:     analysis.Stats.ReachingDefinitionSteps,
		ReachingDefinitionCacheHits: analysis.Stats.ReachingDefinitionCacheHits,
		UnreachableSinksSkipped:     analysis.Stats.UnreachableSinksSkipped,
		InformationalFlows:          len(p.result.DataFlowObservations),
		ObservationsOmitted:         analysis.Stats.ObservationsOmitted,
		MethodsDiscovered:           analysis.Stats.MethodsDiscovered,
		MethodsAnalyzed:             analysis.Stats.MethodsAnalyzed,
		MethodsIndexed:              analysis.Stats.MethodsIndexed,
		MethodsTruncated:            analysis.Stats.MethodsTruncated,
		Iterations:                  analysis.Stats.Iterations,
		CacheHits:                   analysis.Stats.CacheHits,
		CacheMisses:                 analysis.Stats.CacheMisses,
		Flows:                       analysis.Stats.Flows,
		Findings:                    len(p.result.DataFlows),
		LimitReached:                analysis.Stats.LimitReached,
	}
	logger.Info("Data-flow analysis complete",
		"sink_methods", analysis.Stats.MethodsAnalyzed,
		"methods_indexed", analysis.Stats.MethodsIndexed,
		"iterations", analysis.Stats.Iterations,
		"findings", len(p.result.DataFlows),
		"limit_reached", analysis.Stats.LimitReached,
		"slice_steps", analysis.Stats.SliceSteps,
		"slices_truncated", analysis.Stats.SlicesTruncated,
		"deferred_slices_truncated", analysis.Stats.DeferredSlicesTruncated,
		"sinks_visited", analysis.Stats.SinksVisited,
		"slice_time_limit_reached", analysis.Stats.SliceTimeLimitReached,
		"slice_time_limit_phase", analysis.Stats.SliceTimeLimitPhase,
	)
}

func sdkOnlyUnresolvedDataFlow(flow types.DataFlowFinding, sdkPaths map[string]bool) bool {
	unresolved := false
	for _, step := range flow.Path {
		// Missing provenance or an application/manifest-connected step is not
		// enough to qualify as an SDK-only diagnostic. sdkPaths covers both
		// classified libraries and class-locally fingerprinted minified
		// SDKs (e.g. R8-renamed GMS Ads), whose paths deferredPaths holds.
		if !sdkPaths[step.File] {
			return false
		}
		unresolved = unresolved || step.Type == "unresolved_dispatch"
	}
	return unresolved
}

const (
	privateProviderFlow  = "private_provider_uri"
	privateInstallStatus = "private_package_installer_status"
	// privateLifecycleEntry describes an Intent-tainted path whose callback
	// belongs to a manifest component with effective exported=false.
	privateLifecycleEntry = "private_lifecycle_entry"
	// privateReceiverEntry marks a flow whose source callback lives in a
	// manifest receiver that is not effectively exported: the retained path
	// starts at a callback no outside caller can reach.
	privateReceiverEntry = "private_receiver_entry"
)

func privateDataFlowContext(flow types.DataFlowFinding, files map[string]*types.FileAnalysis, providers, receivers map[string]bool, exported map[string]struct{}, componentSets ...map[string]struct{}) string {
	if len(flow.Path) == 0 || flow.Path[0].Type != "source" {
		return ""
	}
	source := flow.Path[0]
	class, callback, ok := strings.Cut(source.Method, "->")
	if !ok || class == "" {
		return ""
	}
	class = serviceClassDescriptor(class)
	if len(componentSets) > 0 && isPrivateComponentIntentFlow(flow, class, callback, componentSets[0], exported) {
		return privateLifecycleEntry
	}
	switch flow.Category {
	case dataflowPathTraversalCategory:
		providerParameter := flow.Source == source.Method+" [app-internal entry point]" || flow.Source == source.Method+" [IPC entry point]"
		if providers[class] && providerParameter &&
			(strings.HasPrefix(callback, "openFile(Landroid/net/Uri;") || strings.HasPrefix(callback, "openAssetFile(Landroid/net/Uri;") ||
				strings.HasPrefix(callback, "openTypedAssetFile(Landroid/net/Uri;")) {
			return privateProviderFlow
		}
	case "command_injection", "intent_redirection":
		file := files[source.File]
		if !receivers[class] || callback != "onReceive(Landroid/content/Context;Landroid/content/Intent;)V" ||
			file == nil || file.SmaliClass == nil || serviceClassDescriptor(file.SmaliClass.Name) != class {
			return ""
		}
		// The precise install-status context wins when it matches; otherwise a
		// private (non-exported) receiver cannot receive an attacker-supplied
		// Intent from outside the app: the hijack/redirection path starts at a
		// callback only this app (or the platform on its behalf) can trigger.
		// Unknown export state (nil set) keeps the legacy behavior.
		if exported != nil {
			if _, isExported := exported[strings.ReplaceAll(class, "/", ".")]; !isExported {
				return privateReceiverEntry
			}
		}
		// Exported receivers keep the legacy install-status refinement.
		getter, key := "getStringExtra", "android.content.pm.extra.PACKAGE_NAME"
		if flow.Category == "intent_redirection" {
			getter, key = "getParcelableExtra", "android.intent.extra.INTENT"
		}
		for _, method := range file.SmaliClass.Methods {
			if method.Name+"("+method.Params+")"+method.ReturnType != callback {
				continue
			}
			var packageStatus bool
			for _, literal := range method.StringConsts {
				packageStatus = packageStatus || literal.Value == "android.content.pm.extra.STATUS"
			}
			if !packageStatus {
				return ""
			}
			for _, call := range method.Invokes {
				if call.Line != source.Line || serviceClassDescriptor(call.Class) != "android/content/Intent" || call.Method != getter || len(call.Registers) < 2 {
					continue
				}
				for _, literal := range method.StringConsts {
					if literal.Line == call.Line-1 && literal.Register == call.Registers[1] && literal.Value == key {
						return privateInstallStatus
					}
				}
			}
		}
	}
	return ""
}

// manifestComponentSets returns all component names and those with effective
// export, reusing the manifest bridge on the retained manifest source.
// A nil result means export state is unknown; an empty non-nil map means the
// manifest was present and no components are effectively exported.
func (p *Pipeline) manifestComponentSets() (map[string]struct{}, map[string]struct{}) {
	manifest := retainedAPKManifest(p.result)
	if manifest == nil {
		return nil, nil
	}
	all := make(map[string]struct{})
	for _, group := range [][]axml.Component{manifest.Activities, manifest.Services, manifest.Receivers, manifest.Providers} {
		for _, component := range group {
			if component.Name != "" {
				all[serviceClassDescriptor(manifestComponentName(manifest.Package, component.Name))] = struct{}{}
			}
		}
	}
	report := manifestaudit.Audit("AndroidManifest.xml", manifest)
	p.result.ManifestSummary = buildManifestSummary(manifest, report, p.result.Files)
	exported := make(map[string]struct{}, len(report.ExportedComponents))
	for _, component := range report.ExportedComponents {
		if component.ExportedEffective {
			name := manifestComponentName(manifest.Package, component.Name)
			exported[strings.ReplaceAll(name, "/", ".")] = struct{}{}
		}
	}
	addDataFlowAliasTargets(string(manifest.XMLBytes), manifest.Package, all, exported)
	return all, exported
}

// buildManifestSummary derives the compact header inventory: launcher
// activity (MAIN+LAUNCHER filter), implementation languages from the
// retained file paths, and exported/total component counts.
func buildManifestSummary(manifest *axml.Manifest, report *manifestaudit.Report, files map[string]*types.FileAnalysis) *types.ManifestSummary {
	summary := &types.ManifestSummary{
		Package:            manifest.Package,
		Activities:         report.Counts.Activities,
		Services:           report.Counts.Services,
		Receivers:          report.Counts.Receivers,
		Providers:          report.Counts.Providers,
		ExportedActivities: report.Counts.ExportedActivities,
		ExportedServices:   report.Counts.ExportedServices,
		ExportedReceivers:  report.Counts.ExportedReceivers,
		ExportedProviders:  report.Counts.ExportedProviders,
	}
	for _, component := range manifest.Activities {
		launcher := false
		for _, filter := range component.IntentFilts {
			hasMain, hasLauncher := false, false
			for _, action := range filter.Actions {
				hasMain = hasMain || action == "android.intent.action.MAIN"
			}
			for _, category := range filter.Categories {
				hasLauncher = hasLauncher || category == "android.intent.category.LAUNCHER" || category == "android.intent.category.LEANBACK_LAUNCHER"
			}
			launcher = launcher || (hasMain && hasLauncher)
		}
		if launcher && component.Name != "" {
			summary.MainActivity = manifestComponentName(manifest.Package, component.Name)
			break
		}
	}
	java, kotlin := false, false
	for path := range files {
		lower := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
		switch {
		case strings.HasSuffix(lower, ".kt"), strings.Contains(lower, "/kotlin/"):
			kotlin = true
		case strings.HasSuffix(lower, ".java"), strings.HasSuffix(lower, ".smali"):
			java = true
		}
	}
	if java {
		summary.Languages = append(summary.Languages, "Java")
	}
	if kotlin {
		summary.Languages = append(summary.Languages, "Kotlin")
	}
	return summary
}

// scopedManifestComponentSet keeps component export state attached to the APK
// manifest that declared it. Recovered DEX may come from a nested APK whose
// components are unrelated to the outer package; a process-wide union would
// incorrectly transfer exported state between those archives.
type scopedManifestComponentSet struct {
	components map[string]struct{}
	exported   map[string]struct{}
}

func unionDataFlowManifestSets(components, exported map[string]struct{}, scoped map[string]scopedManifestComponentSet) (map[string]struct{}, map[string]struct{}) {
	if components == nil && exported == nil && len(scoped) == 0 {
		return nil, nil
	}
	all, public := map[string]struct{}{}, map[string]struct{}{}
	add := func(cs, es map[string]struct{}) {
		for class := range cs {
			all[strings.ReplaceAll(serviceClassDescriptor(class), "/", ".")] = struct{}{}
		}
		for class := range es {
			public[strings.ReplaceAll(serviceClassDescriptor(class), "/", ".")] = struct{}{}
		}
	}
	add(components, exported)
	for _, set := range scoped {
		add(set.components, set.exported)
	}
	return all, public
}

func (p *Pipeline) manifestComponentSetsByScope() map[string]scopedManifestComponentSet {
	sets := make(map[string]scopedManifestComponentSet)
	if p == nil || p.result == nil {
		return sets
	}
	owners := recoveredManifestOwners(p.result)
	paths := make([]string, 0, len(p.result.Files))
	for path := range p.result.Files {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	for _, path := range paths {
		file := p.result.Files[path]
		if file == nil || file.XMLData == nil || file.XMLData.ManifestSource == "" || file.XMLData.ManifestSourceTruncated {
			continue
		}
		manifest, err := bridgeDecodeManifest([]byte(file.XMLData.ManifestSource))
		if err != nil || manifest == nil {
			continue
		}
		scope := manifestReachabilityScope(canonicalArtifactPath(p.result.TargetDir, path), file, owners)
		set, exists := sets[scope]
		if !exists {
			set = scopedManifestComponentSet{components: make(map[string]struct{}), exported: make(map[string]struct{})}
		}
		for _, group := range [][]axml.Component{manifest.Activities, manifest.Services, manifest.Receivers, manifest.Providers} {
			for _, component := range group {
				if component.Name == "" {
					continue
				}
				name := serviceClassDescriptor(manifestComponentName(manifest.Package, component.Name))
				set.components[name] = struct{}{}
			}
		}
		report := manifestaudit.Audit(path, manifest)
		for _, component := range report.ExportedComponents {
			if component.ExportedEffective {
				name := manifestComponentName(manifest.Package, component.Name)
				set.exported[strings.ReplaceAll(name, "/", ".")] = struct{}{}
			}
		}
		addDataFlowAliasTargets(file.XMLData.ManifestSource, manifest.Package, set.components, set.exported)
		sets[scope] = set
	}
	p.inheritDataFlowComponentSets(sets)
	return sets
}

func componentSetsForDataFlow(result *types.AnalysisResult, flow types.DataFlowFinding, scoped map[string]scopedManifestComponentSet,
	fallbackComponents, fallbackExported map[string]struct{}) (map[string]struct{}, map[string]struct{}) {
	if result == nil || len(flow.Path) == 0 || len(scoped) == 0 {
		return fallbackComponents, fallbackExported
	}
	source := flow.Path[0]
	file := result.Files[source.File]
	if file == nil {
		return fallbackComponents, fallbackExported
	}
	owners := recoveredManifestOwners(result)
	scope := manifestReachabilityScope(canonicalArtifactPath(result.TargetDir, source.File), file, owners)
	set, ok := scoped[scope]
	if !ok {
		return fallbackComponents, fallbackExported
	}
	return set.components, set.exported
}

func manifestComponentName(pkg, name string) string {
	if strings.HasPrefix(name, ".") {
		return pkg + name
	}
	if !strings.Contains(name, ".") {
		return pkg + "." + name
	}
	return name
}

// exportedComponentSet remains a small convenience wrapper for callers that
// need only effective public components.
func (p *Pipeline) exportedComponentSet() map[string]struct{} {
	_, exported := p.manifestComponentSets()
	return exported
}

func isPrivateComponentIntentFlow(flow types.DataFlowFinding, class, callback string, components, exported map[string]struct{}) bool {
	if components == nil || exported == nil || flow.Label&uint64(dataflow.LabelIntent) == 0 {
		return false
	}
	className := strings.TrimSuffix(strings.TrimPrefix(class, "L"), ";")
	if _, component := components[className]; !component {
		return false
	}
	if _, isExported := exported[strings.ReplaceAll(className, "/", ".")]; isExported {
		return false
	}
	switch flow.Category {
	case "command_injection", "intent_redirection", "broadcast_interception", "ssrf":
	default:
		return false
	}
	switch {
	case strings.HasPrefix(callback, "onNewIntent(Landroid/content/Intent;"):
		return true
	case strings.HasPrefix(callback, "onStartCommand(Landroid/content/Intent;"):
		return true
	case strings.HasPrefix(callback, "onBind(Landroid/content/Intent;") || strings.HasPrefix(callback, "onRebind(Landroid/content/Intent;") || strings.HasPrefix(callback, "onUnbind(Landroid/content/Intent;") || strings.HasPrefix(callback, "onTaskRemoved(Landroid/content/Intent;"):
		return true
	case strings.HasPrefix(callback, "onReceive(Landroid/content/Context;Landroid/content/Intent;"):
		return true
	case strings.HasPrefix(callback, "onCreate(Landroid/os/Bundle;"):
		return true
	default:
		return false
	}
}

// mergeDataflowIntoHotspots projects retained data-flow findings into the
// file-match universe so hotspot scoring and the heatmap see them, then
// recomputes hotspots. Synthetic matches are tagged so the typed-findings
// conversion does not emit them twice.
func (p *Pipeline) mergeDataflowIntoHotspots(scorer *analyzer.Scorer) {
	if p.result == nil || scorer == nil {
		return
	}
	added := 0
	for _, flow := range dedupeDataflows(p.result.DataFlows) {
		item := typedFindingFromDataFlow(flow, nil)
		if item.Kind != finding.KindVulnerability {
			continue
		}
		sev := types.ParseSeverity(item.Severity)
		if sev != types.SeverityHigh && sev != types.SeverityMedium {
			continue
		}
		fa, ok := p.result.Files[flow.Location.File]
		if !ok || fa == nil {
			continue
		}
		source := flow.Source + " -> " + flow.Sink
		if len(source) > 160 {
			source = source[:157] + "..."
		}
		fa.Matches = append(fa.Matches, types.Match{
			SourceLocation: types.SourceLocation{File: fa.Path, Line: flow.Location.Line},
			Categorized:    types.Categorized{Category: types.CategoryDataFlow},
			Scored:         types.Scored{Score: float64(types.GetCategoryInfo(types.CategoryDataFlow).Priority)},
			Text:           "Static data-flow (" + flow.Category + "): " + source,
			Context:        "Retained data-flow path; reachability requires verification",
			Pattern:        flow.Category,
			Severity:       sev,
			Metadata:       map[string]string{"synthetic_dataflow": "true", "detector": "summary_dataflow"},
		})
		p.result.Stats.TotalMatches++
		p.result.MatchesByCategory[types.CategoryDataFlow]++
		added++
	}
	if added == 0 {
		return
	}
	p.result.Hotspots = scorer.CalculateHotspots(p.result.Files, 50)
	types.SortHotspotsByScore(p.result.Hotspots)
	p.stats.HotspotsTotal.Store(int64(len(p.result.Hotspots)))
	logger.Warn("dataflow findings projected into hotspots",
		"synthetic_matches", added, "hotspots", len(p.result.Hotspots))
}
