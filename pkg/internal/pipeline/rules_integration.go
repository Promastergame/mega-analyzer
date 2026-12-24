package pipeline

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"mega-analyzer/pkg/internal/configs"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
	"mega-analyzer/pkg/internal/verdict"
	"mega-analyzer/pkg/logger"
)

// ─────────────────────────────────────────────────────────────────────────────
// RULE ENGINE INTEGRATION
// ─────────────────────────────────────────────────────────────────────────────

// loadedRulesFingerprint is an FNV-1a hash of every rule file the engine
// loaded. It is mixed into the content-cache version so cached analysis
// results are invalidated automatically whenever detection rules change.
var loadedRulesFingerprint atomic.Uint32

func mixFNV(h uint32, data []byte) uint32 {
	for _, b := range data {
		h ^= uint32(b)
		h *= 16777619
	}
	return h
}

func loadRulesEngine() *rules.Engine {
	engine := rules.NewEngine()

	ruleFiles := []string{
		"permission_rules.json",
		"malware_combos.json",
		"banking_threats.json",
		"context_downgrades.json",
	}

	baseDirs := []string{
		"pkg/internal/configs",
		"internal/configs",
		"configs",
		"",
	}

	loaded := 0
	fp := uint32(2166136261) // FNV-1a offset basis
	for _, file := range ruleFiles {
		if data, ok := loadRulesFile(engine, baseDirs, file); ok {
			loaded++
			fp = mixFNV(fp, data)
		} else {
			// Набор правил недоступен: скан пойдёт с меньшим числом проверок,
			// и «чисто» по такому скану ничего не доказывает.
			verdict.MarkDegraded("rules", "rule file "+file+" could not be loaded")
		}
	}

	// Пользовательские правила (в том числе context-правила для гашения
	// ложных срабатываний) подхватываются из каталога, если он задан.
	if dir := strings.TrimSpace(os.Getenv("MEGA_ANALYZER_RULES_DIR")); dir != "" {
		if err := engine.LoadRulesFromDir(dir); err != nil {
			verdict.MarkDegraded("rules", "extra rules directory unreadable: "+err.Error())
		} else {
			fp = mixExtraRulesFingerprint(fp, dir)
		}
	}
	loadedRulesFingerprint.Store(fp)

	if loaded == 0 || engine.Stats().TotalRules == 0 {
		verdict.MarkDegraded("rules", "no rules loaded")
		return nil
	}

	reportRuleHealth(engine)
	return engine
}

// reportRuleHealth проверяет межправиловые контракты (ссылки композитов,
// context-правила) после загрузки ВСЕХ наборов и фиксирует деградацию, если
// часть правил отброшена или граф правил сломан.
func reportRuleHealth(engine *rules.Engine) {
	for _, issue := range engine.Lint() {
		if issue.Level == rules.LintError {
			logger.Warn("Rule lint error", "rule", issue.RuleID, "message", issue.Message)
		} else {
			logger.Debug("Rule lint warning", "rule", issue.RuleID, "message", issue.Message)
		}
	}
	if h := engine.Health(); h.Degraded() {
		verdict.MarkDegraded("rules", h.String())
	}
}

// mixExtraRulesFingerprint подмешивает содержимое каталога пользовательских
// правил в отпечаток, чтобы кэш анализа инвалидировался при их изменении.
func mixExtraRulesFingerprint(fp uint32, dir string) uint32 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fp
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		fp = mixFNV(fp, []byte(n))
		if data, err := os.ReadFile(filepath.Join(dir, n)); err == nil {
			fp = mixFNV(fp, data)
		}
	}
	return fp
}

func loadRulesFile(engine *rules.Engine, baseDirs []string, file string) ([]byte, bool) {
	for _, dir := range baseDirs {
		path := file
		if dir != "" {
			path = filepath.Join(dir, file)
		}
		if _, err := os.Stat(path); err != nil {
			continue
		}
		if err := engine.LoadRulesFromFile(path); err != nil {
			logger.Warn("Failed to load rules file", "file", path, "error", err)
			return nil, false
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			// Fingerprint falls back to the path; loading itself succeeded.
			data = []byte(path)
		}
		return data, true
	}

	// No on-disk file found: fall back to the database baked into the binary.
	if data, ok := configs.File(file); ok {
		if err := engine.LoadRulesFromBytes(file, data); err != nil {
			logger.Warn("Failed to load embedded rules", "file", file, "error", err)
			return nil, false
		}
		return data, true
	}
	return nil, false
}

func (p *Pipeline) applyRuleEngine() {
	if p.rulesEngine == nil || p.result == nil {
		return
	}

	// 1. Global rules — permission gates and single-indicator rules are checked
	//    against the whole-APK context (the manifest + every file's evidence).
	globalCtx := buildRuleContext(p.result)
	results := p.rulesEngine.EvaluateGlobalRules(globalCtx)

	// 2. File-scoped behavioral combos — checked per file so that a "banking
	//    trojan" pattern only fires when its pieces (overlay + accessibility +
	//    exfil, etc.) actually live together in ONE file. Manifest permissions
	//    are APK-wide, so they're injected into every per-file context — that
	//    keeps permission+behavior combos working without re-introducing the
	//    "co-present anywhere" false positives. A real vulnerability inside a
	//    single SDK file still fires: its conditions are co-located there.
	fileScoped := p.evaluateFileScopedCombos(globalCtx.Permissions)
	results = append(results, fileScoped...)
	results = suppressLibraryOnlyNativeLoaderInventory(results, p.result)
	results = promoteDispatchedC2Rules(results, p.result)

	// Filter out banking threat rules for game applications (too many false positives).
	isGame := isGameApp(p.result)
	if isGame {
		results = filterBankingRules(results)
		results = filterGameRules(results)
	}
	results = consolidateCapabilities(p.rulesEngine.ApplySupersedes(results))

	if len(results) == 0 {
		return
	}

	matches := make([]types.Match, 0, len(results))
	for _, res := range results {
		matches = append(matches, buildRuleMatch(res))
	}

	p.result.RuleMatches = append(p.result.RuleMatches, matches...)
	logger.Info("Rule engine matched",
		"matches", len(matches),
		"file_scoped", len(fileScoped),
	)
}

// suppressLibraryOnlyNativeLoaderInventory removes a native-loader inventory
// finding when the matched call belongs only to vendored library code. The
// rule is file-scoped so an unrelated app-owned loadLibrary call cannot lend
// evidence to the library's match.
func suppressLibraryOnlyNativeLoaderInventory(results []rules.RuleEvaluationResult, result *types.AnalysisResult) []rules.RuleEvaluationResult {
	if result == nil {
		return results
	}
	kept := make([]rules.RuleEvaluationResult, 0, len(results))
	for _, item := range results {
		if item.RuleID != "dropper_native_payload" || item.MatchedFile == "" {
			kept = append(kept, item)
			continue
		}
		file := result.Files[item.MatchedFile]
		if file == nil {
			for path, candidate := range result.Files {
				if candidate != nil && (candidate.Path == item.MatchedFile || path == item.MatchedFile) {
					file = candidate
					break
				}
			}
		}
		if file == nil || file.IsAppCode {
			kept = append(kept, item)
			continue
		}
		if !file.IsLibrary && (file.SmaliClass == nil || !file.SmaliClass.IsLibrary) {
			kept = append(kept, item)
		}
	}
	return kept
}

// evaluateFileScopedCombos runs the file-scoped behavioral combo rules against
// each file individually and returns one result per matching rule (deduped by
// rule ID, tagged with the first file it fired in). globalPerms carries the
// APK-wide manifest permissions into every per-file context.
func (p *Pipeline) evaluateFileScopedCombos(globalPerms []string) []rules.RuleEvaluationResult {
	filesMap := p.result.Files
	if len(filesMap) == 0 {
		return nil
	}
	manifestContexts, manifestOwners := fileScopedManifestContexts(p.result, globalPerms)

	// Deterministic order: p.result.Files is a map with randomised iteration.
	// Sorting by path makes both the output order and the "first file that
	// fired this rule" attribution stable across runs.
	keys := make([]string, 0, len(filesMap))
	for k := range filesMap {
		keys = append(keys, k)
	}
	// Prefer app-code evidence over a library hit, then stable path order.
	sort.Slice(keys, func(i, j int) bool {
		a, b := filesMap[keys[i]], filesMap[keys[j]]
		ai, bi := a != nil && a.IsAppCode, b != nil && b.IsAppCode
		if ai != bi {
			return ai
		}
		return keys[i] < keys[j]
	})
	files := make([]*types.FileAnalysis, len(keys))
	contexts := make([]*rules.ConditionContext, len(keys))
	for i, k := range keys {
		files[i] = filesMap[k]
		if files[i] != nil {
			scope := manifestReachabilityScope(canonicalArtifactPath(p.result.TargetDir, k), files[i], manifestOwners)
			contexts[i] = manifestContexts[scope]
		}
	}

	// This loop was the single slowest thing in post-processing: one full
	// rule-context rebuild plus a pass over every file-scoped rule, for every
	// file in the APK, on one core while the scan workers sat idle.
	//
	// Each file is evaluated against read-only analysis state, so the work
	// parallelises cleanly. Results are collected per file and merged in file
	// order afterwards, which keeps both the output order and the "first file
	// that fired this rule" attribution byte-identical to the serial version.
	perFile := make([][]rules.RuleEvaluationResult, len(files))

	workers := p.fileScopedWorkerCount(len(files))

	if workers > 1 {
		var wg sync.WaitGroup
		var next atomic.Int64
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(next.Add(1)) - 1
					if i >= len(files) {
						return
					}
					perFile[i] = evaluateOneFileScoped(p.rulesEngine, files[i], nil, contexts[i])
				}
			}()
		}
		wg.Wait()
	} else {
		for i := range files {
			perFile[i] = evaluateOneFileScoped(p.rulesEngine, files[i], nil, contexts[i])
		}
	}

	indices := make(map[string]int)
	var out []rules.RuleEvaluationResult
	for i, results := range perFile {
		for _, res := range results {
			// files[i] is guaranteed non-nil when results is non-empty, because
			// evaluateOneFileScoped returns nil for nil/evidenceless files.
			if files[i] != nil {
				if files[i].IsLibrary {
					// Namespace attribution is not a trust guarantee. Keep the
					// finding, but distinguish library-only static evidence.
					if res.Severity == "critical" {
						res.Severity = "high"
					} else if res.Severity == "high" {
						res.Severity = "medium"
					}
					if res.Score > 60 {
						res.Score = 60
					}
					if res.Confidence == 0 || res.Confidence > 0.5 {
						res.Confidence = 0.5
					}
					res.Limitations = append(res.Limitations, "This rule matched known library code only; bundled libraries may still be modified or malicious, and reachability is unknown.")
					if res.RuleID == "evasion_delayed_execution" || res.RuleID == "phishing_custom_tabs" || res.RuleID == "persistence_work_manager" {
						res.Severity, res.Score, res.FindingKind = "info", 0, "inventory"
						res.Limitations = append(res.Limitations, "SDK browser or scheduling implementation references alone do not establish app-owned phishing, persistence or delayed payload execution.")
					}
					// Capability co-presence inside a bundled SDK is not app
					// behaviour: file/network APIs co-occur in every ad SDK
					// cache layer, and sendBroadcast+"token" matches internal
					// SDK messaging. Without the concrete straight-line
					// witness (file bytes reaching a network stream) these
					// stay inventory; a proven flow keeps its capped score.
					if res.RuleID == "insecure_broadcast" || (res.RuleID == "data_exfil_file_theft" && !ruleResultHasFactEvidence(res, "collection.file_to_network_write")) {
						res.Severity, res.Score, res.FindingKind = "info", 0, "inventory"
						res.Limitations = append(res.Limitations, "Known library code matched capability co-presence only, without a concrete data-flow witness; bundled SDKs routinely combine these APIs internally.")
					}
				}
				res.MatchedFile = files[i].Path
			} else {
				res.MatchedFile = keys[i]
			}
			if j, ok := indices[res.RuleID]; ok {
				if strongerRuleWitness(res, out[j]) {
					out[j] = res
				}
				continue
			}
			indices[res.RuleID] = len(out)
			out = append(out, res)
		}
	}
	return out
}

// ruleResultHasFactEvidence reports whether a concrete fact witness (not
// mere condition co-presence) supports the result.
func ruleResultHasFactEvidence(res rules.RuleEvaluationResult, fact string) bool {
	for _, ev := range res.Evidence {
		if ev.Type == "fact" && ev.Expected == fact {
			return true
		}
	}
	return false
}

// File-scoped rules share the scan's concurrency budget. Starting NumCPU
// goroutines here used to ignore -workers and constrained GOMAXPROCS settings.
func (p *Pipeline) fileScopedWorkerCount(files int) int {
	if files <= 0 {
		return 0
	}
	return max(1, min(p.effectiveWorkerCount(), runtime.GOMAXPROCS(0), files))
}

// evaluateOneFileScoped evaluates the file-scoped combo rules against a single
// file's evidence. Returns nil when the file carries nothing worth evaluating.
func evaluateOneFileScoped(engine *rules.Engine, fa *types.FileAnalysis, globalPerms []string, manifest ...*rules.ConditionContext) []rules.RuleEvaluationResult {
	if !fileMayMatchCombo(fa) {
		return nil
	}
	fileCtx := buildFileContext(fa, globalPerms)
	if fileCtx == nil {
		return nil
	}
	if len(manifest) > 0 && manifest[0] != nil {
		// addRuleSource (not a raw map swap) keeps ctx.Permissions in sync
		// with the sources: the condition sets are built from the slice, so a
		// map-only assignment silently hid every recovered-container
		// permission from the file-scoped condition sets.
		for permKey, permSource := range manifest[0].Sources["permission"] {
			addRuleSource(fileCtx, "permission", permKey, permSource)
		}
		// Manifest facts (accessibility-service marker, legacy JS bridge)
		// describe the APK as a whole — every file-scoped rule may reference
		// them, so propagate the whole fact pool instead of a hardcoded key.
		for factKey, factSource := range manifest[0].Sources["fact"] {
			addRuleSource(fileCtx, "fact", factKey, factSource)
		}
		// Recovered-container manifest evidence (component names like
		// KeepAliveDreamService) travels through the shared manifest context;
		// propagate it the same way.
		for strKey, strSource := range manifest[0].Sources["string"] {
			addRuleSource(fileCtx, "string", strKey, strSource)
		}
	}
	results := engine.EvaluateFileScopedRules(fileCtx)
	qualifyAdvertisingRules(results, fileCtx)
	if proof, ok := fileCtx.Sources["fact"]["collection.file_to_network_write"]; ok {
		for i := range results {
			if results[i].RuleID == "data_exfil_file_theft" {
				results[i].Severity, results[i].Score = "high", 72
				results[i].Message = "File bytes are read into a buffer and that same buffer is written to an HTTP connection output stream on one straight-line method path. Runtime transmission and authorization remain unverified."
				results[i].Evidence = append(results[i].Evidence, rules.ConditionEvidence{Type: "fact", Expected: "collection.file_to_network_write", Observed: "collection.file_to_network_write", Source: proof})
			}
		}
	}
	return results
}

// fileMayMatchCombo is a cheap pre-filter: behavioral combos need code-level
// evidence, so only files with a parsed smali class or existing matches are
// worth building a per-file context for.
func fileMayMatchCombo(fa *types.FileAnalysis) bool {
	if fa == nil {
		return false
	}
	// Compression dictionaries are source data, not executable application
	// evidence. Their long concatenated word lists can contain URL-looking
	// fragments (for example "http://www." followed by a disposable-looking
	// suffix) and must not satisfy file-scoped malware combos.
	if networkrefs.IsCompressionDictionaryPath(fa.Path) {
		return false
	}
	// Library files are allowed: a combo that matches only library code is
	// retained with an explicit "known library code" limitation annotation
	// (TestFileScopedPrefersAppAndKeepsLibraryFinding). The stealth-combo FP
	// risk was removed by tightening the rule conditions instead — generic
	// noHistory/excludeFromRecents strings no longer participate.
	if fa.SmaliClass != nil {
		return true
	}
	return len(fa.Matches) > 0
}

// buildFileContext builds a rule-evaluation context from a SINGLE file's
// evidence (its matches + parsed smali class), with the APK-wide manifest
// permissions injected so permission conditions still resolve. Returns nil
// when the file carries no code-level signal worth evaluating.
func buildFileContext(fa *types.FileAnalysis, globalPerms []string) *rules.ConditionContext {
	ctx := newSourceRuleContext()
	ctx.Permissions = append([]string(nil), globalPerms...)
	appendFileRuleSources(ctx, fa)
	return ctx
}

// ─────────────────────────────────────────────────────────────────────────────
// CONTEXT BUILDING
// ─────────────────────────────────────────────────────────────────────────────

type stringCollector struct {
	set   map[string]struct{}
	items []string
}

func newCollector() *stringCollector {
	return &stringCollector{set: make(map[string]struct{}, 128)}
}

func (c *stringCollector) add(val string) {
	v := strings.TrimSpace(val)
	if v == "" {
		return
	}
	if _, ok := c.set[v]; ok {
		return
	}
	c.set[v] = struct{}{}
	c.items = append(c.items, v)
}

func (c *stringCollector) addWithLower(val string) {
	c.add(val)
	lower := strings.ToLower(val)
	if lower != val {
		c.add(lower)
	}
}

func buildRuleContext(result *types.AnalysisResult) *rules.ConditionContext {
	ctx := newSourceRuleContext()
	if result == nil {
		return ctx
	}
	appendManifestRuleSources(ctx, result)
	appendRecoveredManifestSources(ctx, result)
	appendPayloadRecoveryFacts(ctx, result)
	paths := make([]string, 0, len(result.Files))
	for path := range result.Files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		appendFileRuleSources(ctx, result.Files[path])
	}
	appendUSSDForwardingFacts(ctx, result)
	return ctx
}

// appendPayloadRecoveryFacts publishes the offline-recovery verdict as a rule
// fact. The encrypted-stage container is the difference between a plugin
// framework and a dropper: combos keyed only on DexClassLoader +
// REQUEST_INSTALL_PACKAGES scored CRITICAL on any legitimate self-updating
// app (checker round E). The fact is true when a container was actually
// recovered offline, or when opaque high-entropy assets co-occur with
// dynamic-load evidence in app code (recovery attempted, transform unknown).
func appendPayloadRecoveryFacts(ctx *rules.ConditionContext, result *types.AnalysisResult) {
	if result == nil {
		return
	}
	recovered := false
	if cr := result.CodeRecovery; cr != nil && cr.DecryptedPayloads > 0 {
		recovered = true
	}
	if !recovered {
		for i := range result.ArtifactFindings {
			r := result.ArtifactFindings[i].Reason
			if strings.HasPrefix(r, "Encrypted second-stage container recovered offline") ||
				strings.HasPrefix(r, "Decrypted embedded payload") {
				recovered = true
				break
			}
		}
	}
	if !recovered && result.CodeRecovery != nil && len(result.CodeRecovery.HighEntropyAssets) > 0 {
		for _, fa := range result.Files {
			if fa == nil || !fa.IsAppCode {
				continue
			}
			for _, m := range fa.Matches {
				if m.Category == types.CategoryDynamicLoad {
					recovered = true
					break
				}
			}
			if recovered {
				break
			}
		}
	}
	if recovered {
		addRuleSource(ctx, "fact", "payload.encrypted_stage_container", rules.EvidenceSource{
			File:    "AndroidManifest.xml",
			Snippet: "offline recovery recovered or evidenced an encrypted second-stage container (high-entropy assets, in-memory DEX loading, installer capability)",
		})
	}
}

// appendRecoveredManifestSources publishes the permission declarations of
// embedded-container manifests ("staged-stream-recovered!/AndroidManifest.xml")
// into the APK-wide rule context. The stage-2 installer's permissions (media
// projection, secure settings, boot) are the ones the RAT actually needs, and
// file-scoped combos reference them — the outer manifest alone would hide the
// payload's capability set (checker round E).
func appendRecoveredManifestSources(ctx *rules.ConditionContext, result *types.AnalysisResult) {
	if result == nil {
		return
	}
	paths := make([]string, 0, 4)
	for path := range result.Files {
		slash := filepath.ToSlash(strings.ToLower(path))
		if strings.HasSuffix(slash, "!/androidmanifest.xml") || strings.HasSuffix(slash, "#androidmanifest.xml") {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	for _, path := range paths {
		fa := result.Files[path]
		appendRecoveredManifestRuleSources(ctx, path, fa)
	}
}

func appendRecoveredManifestRuleSources(ctx *rules.ConditionContext, path string, fa *types.FileAnalysis) {
	if fa == nil {
		return
	}
	if fa.XMLData != nil {
		if !fa.XMLData.ManifestSourceTruncated {
			appendManifestRuleData(ctx, []byte(fa.XMLData.ManifestSource), path)
		}
		for _, perm := range fa.XMLData.Permissions {
			addRuleSource(ctx, "permission", perm, rules.EvidenceSource{File: path, Snippet: perm})
		}
	}
	for _, m := range fa.Matches {
		if m.Category == types.CategoryManifestPermission && m.Pattern != "" {
			addRuleSource(ctx, "permission", m.Pattern, rules.EvidenceSource{File: path, Line: m.Line, Snippet: m.Pattern})
		}
		// Preserve declared component names for rules about persistence while
		// retaining the owning manifest as the evidence source.
		if m.Text != "" && len(m.Text) <= 200 && strings.Contains(m.Text, ".") {
			addRuleSource(ctx, "string", m.Text, rules.EvidenceSource{File: path, Line: m.Line, Snippet: m.Text})
		}
	}
}

func addInvoke(apiCol, classCol, methodCol *stringCollector, inv *types.Invoke) {
	if inv == nil {
		return
	}
	apiCol.addWithLower(inv.Class)
	apiCol.addWithLower(inv.Method)
	apiCol.addWithLower(inv.FullSignature())
	methodCol.addWithLower(inv.Method)

	simple := smaliSimpleClass(inv.Class)
	if simple != "" {
		apiCol.addWithLower(simple)
		classCol.addWithLower(simple)
	}
	classCol.addWithLower(inv.Class)
}

func smaliSimpleClass(className string) string {
	if className == "" {
		return ""
	}
	trim := strings.TrimPrefix(className, "L")
	trim = strings.TrimSuffix(trim, ";")
	if idx := strings.LastIndex(trim, "/"); idx >= 0 && idx+1 < len(trim) {
		return trim[idx+1:]
	}
	return trim
}

// ─────────────────────────────────────────────────────────────────────────────
// MANIFEST PERMISSIONS
// ─────────────────────────────────────────────────────────────────────────────

var manifestPermRe = regexp.MustCompile(`(?i)<uses-permission[^>]*android:name\s*=\s*"([^"]+)"`)
var permLiteralRe = regexp.MustCompile(`(?i)android.permission\.[A-Z0-9_]+`)

func extractPermissionsFromManifest(targetDir string) []string {
	manifestPath := filepath.Join(targetDir, "AndroidManifest.xml")
	data, err := os.ReadFile(manifestPath)
	if err != nil || len(data) == 0 {
		return nil
	}

	content := string(data)
	permCol := newCollector()

	matches := manifestPermRe.FindAllStringSubmatch(content, -1)
	for _, m := range matches {
		if len(m) > 1 {
			permCol.add(m[1])
		}
	}

	literals := permLiteralRe.FindAllString(content, -1)
	for _, p := range literals {
		permCol.add(p)
	}

	return permCol.items
}

// ─────────────────────────────────────────────────────────────────────────────
// RULE MATCH CONVERSION
// ─────────────────────────────────────────────────────────────────────────────

func buildRuleMatch(res rules.RuleEvaluationResult) types.Match {
	res.Evidence = rules.DedupeConditionEvidence(res.Evidence)
	category := ruleCategoryToCategory(res.Category, res.RuleCategory)
	kind := res.FindingKind
	if kind == "" {
		switch strings.ToLower(res.RuleCategory) {
		case "security":
			kind = "vulnerability"
		case "privacy", "evasion", "persistence":
			kind = "inventory"
		}
	}

	// File-scoped combos carry the file they actually fired in; global rules
	// keep the synthetic "rule:<id>" location.
	file := "rule:" + res.RuleID
	scope := "global"
	if res.MatchedFile != "" {
		file = res.MatchedFile
		scope = "file"
	}

	meta := map[string]string{
		"supporting_rules": strings.Join(res.SupportingRules, ", "),
		"rule_id":          res.RuleID,
		"rule_name":        res.RuleName,
		"rule_set":         res.Category,
		"rule_category":    res.RuleCategory,
		"severity":         res.Severity,
		"score":            strconv.Itoa(res.Score),
		"references":       strings.Join(res.References, "; "),
		"tags":             strings.Join(res.Tags, ", "),
		"description":      res.Message,
		"engine_source":    "json_rules",
		"detector":         "json_rules",
		"rule_scope":       scope,
		"finding_kind":     kind,
	}
	if res.MatchedFile != "" {
		meta["matched_file"] = res.MatchedFile
	}

	var evidence []finding.Evidence
	var conditions []string
	seenConditions := make(map[string]struct{}, len(res.Evidence))
	for _, w := range res.Evidence {
		location := finding.Location{File: w.Source.File, Line: w.Source.Line, Class: w.Source.Class, Method: w.Source.Method}
		if location.File == "" {
			location.File = file
		}
		desc := "Matched " + w.Type + ": " + w.Expected
		if w.Negated {
			desc = "Not found in analyzed context: " + w.Expected
		}
		snippet := firstNonEmpty(w.Source.Snippet, w.Observed)
		evidence = append(evidence, finding.NewEvidence("rule_"+w.Type, desc, snippet, location))
		// A condition can have several code witnesses. Keep their locations in
		// evidence while listing the condition once in the explanation.
		if _, seen := seenConditions[desc]; !seen {
			conditions = append(conditions, desc)
			seenConditions[desc] = struct{}{}
		}
	}
	status := "heuristic"
	if kind == "inventory" {
		status = "observation"
		if clipboardSites(res) != "" {
			status = "needs_context"
		}
	}
	limitations := append([]string(nil), res.Limitations...)
	limitations = append(limitations, "Static matches do not establish execution, permission grants or a common data flow between separate indicators.")
	match := types.Match{
		SourceLocation: types.SourceLocation{File: file, Line: 0},
		Categorized:    types.Categorized{Category: category},
		Scored:         types.Scored{Score: float64(res.Score), Confidence: res.Confidence},
		Text:           res.RuleName,
		Pattern:        res.RuleID,
		Context:        res.Message,
		Metadata:       meta,
		Severity:       ruleMatchSeverity(res.Severity),
		IsCritical:     strings.EqualFold(res.Severity, "critical"),
		EvidenceType:   "rule_combination",
		Evidence:       evidence,
		Explanation:    &finding.Explanation{Status: status, Summary: res.Message, Conditions: conditions, Limitations: limitations, NextChecks: append([]string(nil), res.NextChecks...)},
	}
	// Prefer a real code witness to a synthetic global-rule location.
	for _, w := range res.Evidence {
		if w.Source.File != "" && w.Type != "permission" {
			match.SourceLocation = types.SourceLocation{File: w.Source.File, Line: w.Source.Line}
			match.ClassName, match.MethodName = w.Source.Class, w.Source.Method
			break
		}
	}
	if match.Line == 0 && len(evidence) > 0 && evidence[0].Location.File != "" {
		match.SourceLocation = types.SourceLocation{File: evidence[0].Location.File, Line: evidence[0].Location.Line}
	}
	return match
}

func ruleMatchSeverity(value string) types.Severity {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return types.SeverityCritical
	case "high":
		return types.SeverityHigh
	case "medium":
		return types.SeverityMedium
	case "low":
		return types.SeverityLow
	default:
		return types.SeverityInfo
	}
}

// isGameApp detects if the analyzed app is a game. Games have many false positives
// with banking trojan rules due to WebView usage, Firebase, networking, etc.
func isGameApp(result *types.AnalysisResult) bool {
	if result == nil {
		return false
	}

	pkg := strings.ToLower(result.AppPackage)

	// Known game indicators
	gameKeywords := []string{
		"game", "games", "supercell", "brawl", "clash",
		"unity", "unreal", "godot", "cocos",
		"libunity", "libue4", "libgodot",
	}

	for _, kw := range gameKeywords {
		if strings.Contains(pkg, kw) {
			return true
		}
	}

	// Check for game engines in files
	for _, fa := range result.Files {
		if fa == nil {
			continue
		}
		path := strings.ToLower(fa.Path)
		if strings.Contains(path, "libunity") || strings.Contains(path, "libue4") ||
			strings.Contains(path, "libgodot") || strings.Contains(path, "libcocos") {
			return true
		}
	}

	return false
}

// filterBankingRules removes banking threat rules from results for non-financial apps.
// Banking trojan detection rules have high false positive rates for legitimate apps
// that use similar APIs (WebView, Firebase, networking).
func filterBankingRules(results []rules.RuleEvaluationResult) []rules.RuleEvaluationResult {
	bankingRuleIDs := map[string]bool{
		"bank_overlay_classic":                    true,
		"bank_overlay_a11y_modern":                true,
		"bank_overlay_webview_inject":             true,
		"bank_overlay_webview_js_bridge":          true,
		"bank_overlay_custom_tab":                 true,
		"bank_overlay_dynamic_html":               true,
		"bank_session_cookie_steal":               true,
		"bank_session_hijack_intercept":           true,
		"bank_session_hook_network":               true,
		"bank_2fa_intercept_sms":                  true,
		"bank_2fa_intercept_notif":                true,
		"bank_2fa_intercept_a11y":                 true,
		"bank_2fa_intercept_push":                 true,
		"bank_credential_keylog":                  true,
		"bank_credential_screen_capture":          true,
		"bank_credential_form_inject":             true,
		"bank_c2_firebase":                        true,
		"bank_c2_push":                            true,
		"bank_c2_sms":                             true,
		"bank_atm_emulator":                       true,
		"bank_call_intercept":                     true,
		"bank_call_forward":                       true,
		"bank_payment_hijack":                     true,
		"bank_payment_redirect":                   true,
		"bank_crypto_wallet_target":               true,
		"bank_crypto_private_key":                 true,
		"bank_app_probe":                          true,
		"bank_app_target_list":                    true,
		"bank_evasion_emulator_check":             true,
		"bank_evasion_emulator_banking_targeting": true,
		"bank_evasion_geo_targeting":              true,
		"bank_social_push_phishing":               true,
		"bank_social_sms_phishing":                true,
		"rat_reverse_connection":                  true,
	}

	filtered := make([]rules.RuleEvaluationResult, 0, len(results))
	for _, res := range results {
		if !bankingRuleIDs[res.RuleID] {
			filtered = append(filtered, res)
		}
	}
	return filtered
}

func ruleCategoryToCategory(ruleSet string, semantic ...string) types.Category {
	if len(semantic) > 0 {
		switch strings.ToLower(semantic[0]) {
		case "runtime_loading":
			return types.CategoryDynamicLoad
		case "security":
			return types.CategoryVulnerability
		case "privacy":
			return types.CategoryPrivacy
		case "evasion":
			return types.CategoryAntiAnalysis
		case "persistence":
			return types.CategoryManifestInfo
		}
	}
	switch strings.ToLower(ruleSet) {
	case "permission_rules":
		return types.CategoryPermissionRule
	case "malware_indicators":
		return types.CategoryMalwareCombo
	case "banking_threats":
		return types.CategoryBankingThreat
	default:
		return types.CategorySecurity
	}
}

func filterGameRules(results []rules.RuleEvaluationResult) []rules.RuleEvaluationResult {
	gameRuleIDs := map[string]bool{
		"c2_firebase_abuse":           true,
		"bank_target_resolver_probe":  true,
		"adware_hidden_browser":       true,
		"privacy_installed_apps_scan": true,
	}

	filtered := make([]rules.RuleEvaluationResult, 0, len(results))
	for _, res := range results {
		if !gameRuleIDs[res.RuleID] {
			filtered = append(filtered, res)
		}
	}
	return filtered
}
