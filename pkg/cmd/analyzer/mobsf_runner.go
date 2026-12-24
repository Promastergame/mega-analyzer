package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"mega-analyzer/pkg/internal/apkid"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/manifestaudit"
	"mega-analyzer/pkg/internal/nsc"
	"mega-analyzer/pkg/internal/sastrules"
	"mega-analyzer/pkg/internal/scanbus"
	"mega-analyzer/pkg/internal/trackers"
	"mega-analyzer/pkg/internal/types"
)

// runMobSFModules runs the five MobSF-derived sidecar analyzers
// when their corresponding CLI flags are enabled. Each module
// writes its own JSON + Markdown report under analysis_output/mobsf/
// and contributes high-level findings back into the global result.
func (a *App) runMobSFModules(result *types.AnalysisResult, target, outputDir string) {
	a.runMobSFModulesContext(context.Background(), result, target, outputDir)
}

func (a *App) runMobSFModulesContext(ctx context.Context, result *types.AnalysisResult, target, outputDir string) {
	if a == nil || a.opts == nil || result == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !(a.opts.EnableSASTRules || a.opts.EnableTrackers || a.opts.EnableNSCAudit ||
		a.opts.EnableManifestAudit || a.opts.EnableAPKID) {
		return
	}
	dir := filepath.Join(outputDir, "mobsf")
	cache := newMobSFCache(outputDir, a.originalAPKPath, target)
	a.output.Info("Running MobSF-derived modules...")

	type moduleTask struct {
		enabled bool
		run     func(context.Context, *types.AnalysisResult)
	}
	var sastFiles, trackerFiles chan scanbus.File
	sharedFiles := a.opts.EnableSASTRules && a.opts.EnableTrackers &&
		!(cache.has("sast_rules") && cache.has("trackers"))
	if sharedFiles {
		sastFiles = make(chan scanbus.File, 4)
		trackerFiles = make(chan scanbus.File, 4)
	}
	tasks := []moduleTask{
		{a.opts.EnableSASTRules, func(ctx context.Context, local *types.AnalysisResult) {
			a.runSASTRulesContext(ctx, local, target, dir, sastFiles, cache)
		}},
		{a.opts.EnableTrackers, func(ctx context.Context, local *types.AnalysisResult) {
			a.runTrackersContext(ctx, local, target, dir, trackerFiles, cache)
		}},
		{a.opts.EnableManifestAudit, func(_ context.Context, local *types.AnalysisResult) { a.runManifestAudit(local, target, dir, cache) }},
		{a.opts.EnableNSCAudit, func(_ context.Context, local *types.AnalysisResult) { a.runNSCAudit(local, target, dir, cache) }},
		{a.opts.EnableAPKID, func(_ context.Context, local *types.AnalysisResult) {
			a.runAPKID(local, target, dir, cache, a.originalAPKPath)
		}},
	}

	// Three concurrent modules keep SSDs busy without multiplying every
	// module's own worker pool into scheduler and page-cache thrashing.
	parallel := runtime.GOMAXPROCS(0)
	if parallel > 3 {
		parallel = 3
	}
	if parallel < 1 {
		parallel = 1
	}
	// A shared broadcast requires both consumers to drain concurrently. With
	// GOMAXPROCS=1, serializing SAST before trackers would fill the tracker
	// channel and deadlock the producer and SAST consumer.
	if sharedFiles && parallel < 2 {
		parallel = 2
	}
	sem := make(chan struct{}, parallel)
	locals := make([]*types.AnalysisResult, len(tasks))
	var wg sync.WaitGroup
	for i, task := range tasks {
		if !task.enabled {
			continue
		}
		locals[i] = moduleResultView(result)
		wg.Add(1)
		go func(i int, task moduleTask) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			task.run(ctx, locals[i])
		}(i, task)
	}
	var busErr <-chan error
	if sharedFiles {
		ch := make(chan error, 1)
		busErr = ch
		go func() {
			ch <- scanbus.Stream(ctx, target, sastFiles, trackerFiles)
			close(ch)
		}()
	}
	wg.Wait()
	if busErr != nil {
		if err := <-busErr; err != nil {
			a.output.Warning("shared MobSF file stream failed: %v", err)
		}
	}
	// Merge in task order so JSON/report ordering remains deterministic.
	for _, local := range locals {
		if local != nil {
			result.ArtifactFindings = append(result.ArtifactFindings, local.ArtifactFindings...)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Individual runners
// ─────────────────────────────────────────────────────────────────────────────

func (a *App) runSASTRules(result *types.AnalysisResult, target, dir string, files <-chan scanbus.File, cache *mobSFCache) {
	a.runSASTRulesContext(context.Background(), result, target, dir, files, cache)
}

func (a *App) runSASTRulesContext(ctx context.Context, result *types.AnalysisResult, target, dir string, files <-chan scanbus.File, cache *mobSFCache) {
	eng, err := sastrules.NewEngineFromEmbedded()
	if err != nil {
		if files != nil {
			for range files {
			}
		}
		a.output.Warning("SAST rules: %v", err)
		return
	}
	var rep *sastrules.Report
	var cached sastrules.Report
	if cache.load("sast_rules", &cached) {
		rep = &cached
		rep.Target = target
		if files != nil {
			for range files {
			}
		}
		a.output.Info("SAST rules: cache hit")
	} else {
		if files == nil {
			rep, err = eng.ScanContext(ctx, target)
		} else {
			rep, err = eng.ScanFilesContext(ctx, target, files)
		}
	}
	if err != nil {
		a.output.Warning("SAST rules scan failed: %v", err)
		return
	}
	rep.Target = sidecarTarget(target, a.originalAPKPath, result.AppPackage)
	if err := cache.save("sast_rules", rep); err != nil {
		a.output.Warning("SAST cache write: %v", err)
	}
	if err := writeJSON(filepath.Join(dir, "sast_rules.json"), rep); err != nil {
		a.output.Warning("write sast_rules.json: %v", err)
	}
	if err := writeText(filepath.Join(dir, "SAST_RULES.md"), sastrules.RenderMarkdown(rep)); err != nil {
		a.output.Warning("write SAST_RULES.md: %v", err)
	}
	a.output.Success("SAST rules: %d findings (score %d/%s)", len(rep.Matches), rep.Score, rep.Verdict)

	findings := sastrules.SummarizeFindings(rep)
	if len(findings) == 0 {
		result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
			Path: "mobsf/SAST_RULES.md", Severity: types.SeverityInfo,
			Reason: fmt.Sprintf("SAST analysis: %d files, %d decoded DEX classes, %d findings (status: %s)", rep.FilesScanned, rep.DecodedClasses, len(rep.Matches), rep.Verdict),
			Stages: []string{"inventory", "module: sast_rules", "sidecar: mobsf/SAST_RULES.md"},
		})
	}
	for _, fe := range findings {
		artifact := types.ArtifactFinding{
			Path:        fe.Path,
			Line:        fe.Line,
			Severity:    mapSastSeverity(fe.Severity),
			Reason:      fe.Reason,
			Title:       fe.Title,
			Description: fe.Description,
			Payload:     fe.MatchedValue,
			Stages:      []string{"module: sast_rules", "sidecar: mobsf/SAST_RULES.md"},
		}
		location := finding.Location{File: fe.Path, Line: fe.Line}
		if fe.MatchedValue != "" {
			artifact.Evidence = append(artifact.Evidence, finding.NewEvidence("matched_literal", "Matched value", fe.MatchedValue, location))
		}
		if fe.SourceSnippet != "" {
			artifact.Evidence = append(artifact.Evidence, finding.NewEvidence("source_excerpt", "Source excerpt", fe.SourceSnippet, location))
		}
		result.ArtifactFindings = append(result.ArtifactFindings, artifact)
	}
	for _, observation := range rep.Observations {
		result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
			Path: observation.File, Severity: types.SeverityInfo,
			Reason: fmt.Sprintf("[%s] %s", observation.RuleID, observation.ObservationReason),
			Stages: []string{"inventory", "module: sast_rules", "sidecar: mobsf/SAST_RULES.md"},
		})
	}
}

func (a *App) runTrackers(result *types.AnalysisResult, target, dir string, files <-chan scanbus.File, cache *mobSFCache) {
	a.runTrackersContext(context.Background(), result, target, dir, files, cache)
}

func (a *App) runTrackersContext(ctx context.Context, result *types.AnalysisResult, target, dir string, files <-chan scanbus.File, cache *mobSFCache) {
	var rep *trackers.Report
	var err error
	var cached trackers.Report
	if cache.load("trackers", &cached) {
		rep = &cached
		rep.Target = target
		if files != nil {
			for range files {
			}
		}
		a.output.Info("Trackers: cache hit")
	} else {
		if files == nil {
			rep, err = trackers.ScanContext(ctx, target)
		} else {
			rep, err = trackers.ScanFilesContext(ctx, target, files)
		}
	}
	if err != nil {
		a.output.Warning("Trackers scan failed: %v", err)
		return
	}
	rep.Target = sidecarTarget(target, a.originalAPKPath, result.AppPackage)
	if err := cache.save("trackers", rep); err != nil {
		a.output.Warning("Trackers cache write: %v", err)
	}
	if err := writeJSON(filepath.Join(dir, "trackers.json"), rep); err != nil {
		a.output.Warning("write trackers.json: %v", err)
	}
	if err := writeText(filepath.Join(dir, "TRACKERS.md"), trackers.RenderMarkdown(rep)); err != nil {
		a.output.Warning("write TRACKERS.md: %v", err)
	}
	a.output.Success("Trackers: %d detected (verdict: %s)", rep.Total, rep.Verdict)

	if rep.Total > 0 {
		result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
			Path:     "mobsf/TRACKERS.md",
			Severity: trackerVerdictSeverity(rep),
			Reason:   fmt.Sprintf("Detected %d trackers — verdict: %s", rep.Total, rep.Verdict),
			Stages:   []string{"module: trackers", "sidecar: mobsf/TRACKERS.md"},
		})
	}
}

func (a *App) runManifestAudit(result *types.AnalysisResult, target, dir string, cache *mobSFCache) {
	var rep *manifestaudit.Report
	var cached manifestaudit.Report
	if cache.load("manifest_audit", &cached) {
		rep = &cached
		a.output.Info("Manifest audit: cache hit")
	} else {
		manifest, err := manifestaudit.LoadManifest(target)
		if err != nil {
			a.output.Warning("Manifest audit: load: %v", err)
			return
		}
		rep = manifestaudit.Audit(target, manifest)
	}
	rep.Target = sidecarTarget(target, a.originalAPKPath, result.AppPackage)
	if err := cache.save("manifest_audit", rep); err != nil {
		a.output.Warning("Manifest cache write: %v", err)
	}
	if err := writeJSON(filepath.Join(dir, "manifest_audit.json"), rep); err != nil {
		a.output.Warning("write manifest_audit.json: %v", err)
	}
	if err := writeText(filepath.Join(dir, "MANIFEST_AUDIT.md"), manifestaudit.RenderMarkdown(rep)); err != nil {
		a.output.Warning("write MANIFEST_AUDIT.md: %v", err)
	}
	a.output.Success("Manifest audit: %d issues (score %d/%s)", len(rep.Issues), rep.Score, rep.Verdict)

	for _, is := range rep.Issues {
		if manifestRoleCoveredByNative(result, is) {
			continue
		}
		reason := fmt.Sprintf("[%s] %s", is.ID, is.Title)
		stages := []string{"module: manifest_audit", "sidecar: mobsf/MANIFEST_AUDIT.md", "target: AndroidManifest.xml"}
		if component := strings.TrimSpace(is.Component); component != "" {
			reason += ": " + component
			stages = append(stages, "component: "+string(is.ComponentKind)+" "+component)
		}
		payload := is.Payload
		if payload == "" {
			payload = is.Description
		}
		artifact := types.ArtifactFinding{
			Path:     "mobsf/MANIFEST_AUDIT.md",
			Severity: mapManifestSeverity(is.Severity),
			Reason:   reason,
			Payload:  payload,
			Stages:   stages,
		}
		if is.ID == "manifest.default_sms_app_role" || is.ID == "manifest.secret_dialer_code" {
			artifact.Title, artifact.Description = is.Title, is.Description
		}
		if is.ID == "manifest.secret_dialer_code" {
			artifact.Evidence = []finding.Evidence{finding.NewEvidence("manifest_secret_dialer_code", "Declared dialer sequence", is.Payload,
				finding.Location{File: "AndroidManifest.xml", Class: is.Component})}
		}
		result.ArtifactFindings = append(result.ArtifactFindings, artifact)
	}
}

func manifestRoleCoveredByNative(result *types.AnalysisResult, issue manifestaudit.Issue) bool {
	if issue.ID == "manifest.secret_dialer_code" {
		return manifestDialerCodeCoveredByNative(result, issue)
	}
	if result != nil && issue.ID == "manifest.default_sms_app_role" {
		for _, finding := range result.Findings {
			if finding.RuleID == issue.ID {
				return true
			}
		}
	}
	return false
}

func (a *App) runNSCAudit(result *types.AnalysisResult, target, dir string, cache *mobSFCache) {
	var rep *nsc.Report
	var cached nsc.Report
	if cache.load("nsc_audit", &cached) {
		rep = &cached
		a.output.Info("NSC audit: cache hit")
	} else {
		var err error
		rep, err = nsc.AuditDir(target)
		if err != nil {
			a.output.Warning("NSC audit failed: %v", err)
			return
		}
	}
	prepareNSCSidecarPaths(rep, target, a.originalAPKPath)
	rep.Target = sidecarTarget(target, a.originalAPKPath, result.AppPackage)
	if err := cache.save("nsc_audit", rep); err != nil {
		a.output.Warning("NSC cache write: %v", err)
	}
	if err := writeJSON(filepath.Join(dir, "nsc_audit.json"), rep); err != nil {
		a.output.Warning("write nsc_audit.json: %v", err)
	}
	if err := writeText(filepath.Join(dir, "NSC_AUDIT.md"), nsc.RenderMarkdown(rep)); err != nil {
		a.output.Warning("write NSC_AUDIT.md: %v", err)
	}
	a.output.Success("NSC audit: %d findings (score %d/%s)", len(rep.Issues), rep.Score, rep.Verdict)

	for _, is := range rep.Issues {
		if is.Severity == nsc.SevSecure || nativeNSCCoversIssue(result, target, rep, is) {
			continue
		}
		result.ArtifactFindings = append(result.ArtifactFindings, types.ArtifactFinding{
			Path:     "mobsf/NSC_AUDIT.md",
			Severity: mapNSCSeverity(is.Severity),
			Reason:   fmt.Sprintf("[%s] %s", is.ID, is.Title),
			Stages:   []string{"module: nsc_audit", "sidecar: mobsf/NSC_AUDIT.md", "target: " + rep.Source},
		})
	}
}

func (a *App) runAPKID(result *types.AnalysisResult, target, dir string, cache *mobSFCache, originalAPKPath string) {
	var rep *apkid.Report
	var cached apkid.Report
	if cache.load("apkid", &cached) {
		rep = &cached
		rep.Target = target
		a.output.Info("APKiD: cache hit")
	} else {
		var err error
		// Directory targets come from the extractor; APK-scope rules need the
		// original archive bytes (obfuscated zip-entry names), so hand the
		// raw APK path through when we have one.
		opts := apkid.ScanOptions{RawArchivePath: originalAPKPath}
		rep, err = apkid.ScanWithContext(context.Background(), target, opts)
		if err != nil {
			a.output.Warning("APKiD scan failed: %v", err)
			return
		}
	}
	rep.Target = sidecarTarget(target, originalAPKPath, result.AppPackage)
	applyAPKIDBuildContext(rep, result)
	if err := cache.save("apkid", rep); err != nil {
		a.output.Warning("APKiD cache write: %v", err)
	}
	if err := writeJSON(filepath.Join(dir, "apkid.json"), rep); err != nil {
		a.output.Warning("write apkid.json: %v", err)
	}
	a.output.Success("APKiD: %s (score %d, %d signature hits)", rep.Summary, rep.Score, len(rep.Matches))

	result.ArtifactFindings = append(result.ArtifactFindings, apkidArtifactFindings(rep, result)...)
}

// Build tools are one inventory observation across multidex entries. Keep
// packer and behavior fingerprints separate, with their individual severity.
// The sidecar retains every raw signature and its exact entry path.
func apkidArtifactFindings(rep *apkid.Report, result *types.AnalysisResult) []types.ArtifactFinding {
	var artifacts []types.ArtifactFinding
	var compilers []apkid.Match
	for _, m := range rep.Matches {
		if m.Category == apkid.CategoryCompiler || m.ID == "obfuscator.r8_optimizing" {
			compilers = append(compilers, m)
			continue
		}
		stages := []string{"module: apkid", "sidecar: mobsf/apkid.json", "apkid-id: " + m.ID}
		severity, contextReason := apkidMatchIndicator(m, result)
		if severity == types.SeverityInfo {
			stages = append(stages, "inventory")
		}
		if contextReason != "" {
			stages = append(stages, "context: "+contextReason)
		}
		if target := strings.TrimSpace(m.File); target != "" {
			stages = append(stages, "target: "+target)
		}
		artifacts = append(artifacts, types.ArtifactFinding{
			Path:     firstNonEmpty(m.File, "mobsf/apkid.json"),
			Severity: severity,
			Reason:   "APKiD " + string(m.Category) + ": " + m.Name,
			Stages:   stages,
		})
	}
	if len(compilers) > 0 {
		artifacts = append(artifacts, apkidCompilerInventory(compilers))
	}
	return artifacts
}

// apkidIndicatorSeverity maps an APKiD signature category to an honest
// indicator severity. Packers are the strongest malicious-adjacent signal;
// compilers are inventory facts.
func apkidIndicatorSeverity(cat apkid.Category) types.Severity {
	switch cat {
	case apkid.CategoryPacker:
		return types.SeverityHigh
	case apkid.CategoryAntiVM, apkid.CategoryAntiDebug, apkid.CategoryAntiDisasm, apkid.CategoryManipulator:
		return types.SeverityMedium
	case apkid.CategoryObfuscator:
		// R8 full-mode output ships in many benign release builds — a low
		// indicator; the DexGuard-specific rules carry their own weight.
		return types.SeverityLow
	default:
		return types.SeverityInfo
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func writeText(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func mapSastSeverity(s sastrules.Severity) types.Severity {
	switch s {
	case sastrules.SevCritical:
		return types.SeverityCritical
	case sastrules.SevHigh:
		return types.SeverityHigh
	case sastrules.SevMedium:
		return types.SeverityMedium
	case sastrules.SevLow:
		return types.SeverityLow
	}
	return types.SeverityInfo
}

func mapManifestSeverity(s manifestaudit.Severity) types.Severity {
	switch s {
	case manifestaudit.SevCritical:
		return types.SeverityCritical
	case manifestaudit.SevHigh:
		return types.SeverityHigh
	case manifestaudit.SevMedium:
		return types.SeverityMedium
	case manifestaudit.SevLow:
		return types.SeverityLow
	}
	return types.SeverityInfo
}

func mapNSCSeverity(s nsc.Severity) types.Severity {
	switch s {
	case nsc.SevCritical:
		return types.SeverityCritical
	case nsc.SevHigh:
		return types.SeverityHigh
	case nsc.SevMedium:
		return types.SeverityMedium
	case nsc.SevLow:
		return types.SeverityLow
	}
	return types.SeverityInfo
}

func trackerVerdictSeverity(r *trackers.Report) types.Severity {
	switch r.Verdict {
	case "extreme":
		return types.SeverityHigh
	case "heavy":
		return types.SeverityMedium
	case "moderate":
		return types.SeverityLow
	default:
		return types.SeverityInfo
	}
}
