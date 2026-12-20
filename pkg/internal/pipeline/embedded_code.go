package pipeline

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/types"
	"mega-analyzer/pkg/logger"
)

type embeddedCodeIndex struct {
	classes      []embeddedCodeClass
	bundle       *apkloader.OwnedDEXBundle
	source       string
	hash         string
	foldCache    map[string]embeddedFoldCacheValue
	foldSteps    int
	foldBudgeted bool
	// Static data recovery runs sequentially after the code scan and has its
	// own limits, independent of the concurrent string-fold budget above.
	staticAssetBudgeted bool
	// foldMu serializes the shared fold budget and memo while the recovered
	// classes of this index are folded on the scan workers.
	foldMu sync.Mutex
}

type embeddedCodeWork struct {
	payload embeddedCodePayload
	parent  string
	depth   int
	scan    bool
	assets  map[string][]byte
	signers [][]byte
	// original marks an outer DEX already visited by the normal file workers.
	// It is indexed for loaders, rather than treated as a nested payload.
	original bool
}

func readEmbeddedCodeFile(path string, limit int64) ([]byte, error) {
	entry, err := os.Lstat(path)
	if err != nil || !entry.Mode().IsRegular() || entry.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("embedded input is unavailable or is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("embedded input exceeds read budget or is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, fmt.Errorf("embedded input read budget exceeded")
	}
	return data, nil
}

func newEmbeddedDEXIndex(ctx context.Context, data []byte, source string, decrypted bool, classifiers ...*filter.Filter) (index *embeddedCodeIndex, err error) {
	return newEmbeddedDEXIndexScope(ctx, data, source, decrypted, false, classifiers...)
}

func newEmbeddedDEXIndexScope(ctx context.Context, data []byte, source string, decrypted, original bool, classifiers ...*filter.Filter) (index *embeddedCodeIndex, err error) {
	// This is an untrusted parser boundary outside the ordinary file workers.
	defer func() {
		if failure := recover(); failure != nil {
			index, err = nil, fmt.Errorf("embedded DEX parser rejected malformed input: %v", failure)
		}
	}()
	if ctx == nil {
		ctx = context.Background()
	}
	if len(data) > embeddedCodeMaxBytes || !validateEmbeddedDEX(data) {
		return nil, fmt.Errorf("invalid embedded DEX checksum/header or byte budget exceeded")
	}
	// Offline-recovered second stages (the staged-asset stream and the AES
	// matryoshka) carry whole packed applications — the observed dropper DEX
	// held 6668 classes, well over the recursive embedded budget that guards
	// hand-crafted nested payloads. Decrypted containers get the decryptor's
	// own (larger) budget. Original outer DEX has already passed the ordinary
	// scan and uses that bounded whole-app limit for loader indexing too;
	// raw nested DEX retains the tight recursive limit.
	classBudget := int64(embeddedCodeMaxClasses)
	if decrypted || original {
		classBudget = int64(embeddedCodeMaxClasses) * 8
	}
	if binary.LittleEndian.Uint32(data[96:100]) > uint32(classBudget) {
		return nil, fmt.Errorf("embedded class budget exceeded")
	}
	options := apkloader.OwnedDEXOptions{EnableHyperion: true, MinCandidateScore: 2, MaxReachableDepth: 3, MaxReachableMethods: 1024,
		MaxOwnedCodeUnits: 1 << 20, MaxStaticFields: 4096, MaxStaticArrayElements: 65536, MaxStaticBytes: embeddedCodeMaxBytes,
		IncludeStringCryptoHelpers: true,
		OmitTrivialPaddingIR:       original}
	bundle, err := apkloader.CollectDEXOwnedBundleBytes(ctx, data, options, nil)
	if err != nil {
		return nil, err
	}
	if int64(len(bundle.Classes)) > classBudget {
		return nil, fmt.Errorf("embedded class budget exceeded")
	}
	hash := sha256.Sum256(data)
	index = &embeddedCodeIndex{bundle: bundle, source: source, hash: hex.EncodeToString(hash[:]), foldCache: make(map[string]embeddedFoldCacheValue)}
	bytesRead := 0
	for _, unit := range bundle.Classes {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		leaf := false
		if len(classifiers) > 0 && classifiers[0] != nil {
			classification := classifiers[0].ClassifyForPipeline(dexClassVirtualPath(source, unit.ClassName))
			leaf = classification.IsLibrary && !classification.IsAppCode
		}
		// Original DEX was already scanned, including its SDK inventory.
		// This second index is for application loader/decoder discovery; SDK
		// implementations remain callable through the owned resolver. Avoid
		// expanding their text into this index and exhausting its budget on
		// ordinary library code before application recovery can begin.
		if original && leaf {
			continue
		}
		bytesRead += len(unit.IR)
		if bytesRead > 64<<20 {
			return nil, fmt.Errorf("embedded class text budget exceeded")
		}
		reader := parser.NewSmaliParser(string(unit.IR))
		var class *types.SmaliClass
		var parseErr error
		if leaf {
			class, parseErr = reader.ParseSignatures()
		} else {
			class, parseErr = reader.Parse()
		}
		if parseErr != nil {
			return nil, parseErr
		}
		class.IsLibrary = leaf
		lines := reader.Lines()
		for i := range class.Methods {
			method := &class.Methods[i]
			if !leaf && method.LineStart > 0 && method.LineEnd >= method.LineStart && method.LineEnd <= len(lines) {
				method.Body = lines[method.LineStart-1 : method.LineEnd]
			}
		}
		index.classes = append(index.classes, embeddedCodeClass{path: dexClassVirtualPath(source, unit.ClassName), ir: unit.IR, class: class, lines: reader.Lines(), signaturesOnly: leaf})
	}
	statics := bundle.Statics.Values()
	for descriptor, value := range embeddedLiteralStatics(index.classes) {
		if existing, exists := statics[descriptor]; !exists || existing.Kind == apkloader.StaticNull || existing.Kind == apkloader.StaticUnknown {
			statics[descriptor] = value
		}
	}
	bundle.Statics = apkloader.NewOwnedStaticResolver(statics)
	return index, nil
}

func (p *Pipeline) codeRecoverySummary() *types.CodeRecoverySummary {
	if p.result.CodeRecovery == nil {
		p.result.CodeRecovery = &types.CodeRecoverySummary{Status: "analyzed"}
	}
	return p.result.CodeRecovery
}

func (p *Pipeline) recordCodeRecoveryIssue(source, reason string, budget bool) {
	summary := p.codeRecoverySummary()
	seenSource := false
	for _, issue := range summary.Issues {
		seenSource = seenSource || issue.Source == source
		if issue.Source == source && issue.Reason == reason {
			return
		}
	}
	summary.Status = "incomplete"
	if !seenSource {
		summary.UnresolvedSources++
	}
	if budget {
		summary.Budgeted++
	}
	if len(summary.Issues) < 64 {
		summary.Issues = append(summary.Issues, types.CodeRecoveryIssue{Source: source, Reason: reason})
	}
}

// This stage runs before correlations, rule evaluation, dataflow and scoring.
// Recovered classes enter the normal pipeline, including graph construction;
// they are not reduced to a container-description string.
func (p *Pipeline) recoverEmbeddedCode(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	if p.result == nil || p.config == nil || ctx.Err() != nil {
		return
	}
	// Recovered-container scanning is sequential (~45 ms per class: detectors
	// + smali parse per unit), so a packed app's dropped DEX (observed: 6668
	// classes) used to consume the whole global analysis timeout and starve
	// every stage behind it. Give the whole embedded phase its own budget and
	// each recovered container a per-index slice; the budgeted stop is recorded
	// as an honest coverage issue instead of a global timeout.
	scanCtx, scanCancel := context.WithTimeout(ctx, embeddedScanPhaseBudget)
	defer scanCancel()
	root := p.result.TargetDir
	components := sync.OnceValue(func() map[string][]declaredComponent { return rootComponentIndex(root) })
	var sources []string
	var sourceWalkErr error
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			sourceWalkErr = err
			return filepath.SkipAll
		}
		if ctx.Err() != nil {
			sourceWalkErr = ctx.Err()
			return filepath.SkipAll
		}
		if scanCtx.Err() != nil {
			sourceWalkErr = scanCtx.Err()
			return filepath.SkipAll
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if entry.IsDir() {
			if strings.HasPrefix(entry.Name(), "smali") || entry.Name() == "recovered_code" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(filepath.Ext(path), ".dex") {
			rel, _ := filepath.Rel(root, path)
			// DEX files under assets/ are handled as independent embedded
			// payloads below; treating them as parent loader code could enqueue
			// an unscanned copy before the fully scanned asset copy.
			if !isEmbeddedAssetPath(rel) {
				sources = append(sources, path)
			}
		}
		if len(sources) > 16 {
			return filepath.SkipAll
		}
		return nil
	})
	sort.Strings(sources)
	if scanCtx.Err() != nil {
		p.recordCodeRecoveryIssue("embedded code", "recovery scan budget exhausted during source inventory", true)
		return
	}
	if sourceWalkErr != nil {
		p.recordCodeRecoveryIssue("DEX source inventory", "embedded source inventory could not be read", false)
	}
	if len(sources) > 16 {
		p.recordCodeRecoveryIssue("DEX source inventory", "embedded DEX source count budget exceeded", true)
		sources = sources[:16]
	}
	var queue []embeddedCodeWork
	assets, highEntropy, assetIssues := readEmbeddedAssets(root)
	if len(highEntropy) > 0 {
		p.codeRecoverySummary().HighEntropyAssets = highEntropy
	}
	// Media-named Ren'Py asset archives (assets/private.mp3 tar/zip) are
	// classified by container magic and listed by entries; recording them
	// here both labels the layout in the report and drops any budget issue
	// readEmbeddedAssets raised before the classification was available.
	knownArchives := discoverKnownAssetArchives(root, p.result)
	knownArchiveSources := make(map[string]bool)
	if len(knownArchives) > 0 {
		p.codeRecoverySummary().KnownAssetArchives = knownArchives
		for _, archive := range knownArchives {
			knownArchiveSources[archive.Path] = true
		}
	}
	signers := readEmbeddedSigners(root)
	for _, source := range sources {
		data, err := readEmbeddedCodeFile(source, embeddedCodeMaxBytes)
		if err != nil {
			rel, _ := filepath.Rel(root, source)
			p.recordCodeRecoveryIssue(filepath.ToSlash(rel), err.Error(), strings.Contains(err.Error(), "budget"))
			continue
		}
		// Include XOR-only and Base64 loaders as well as crypto/inflate code.
		if !embeddedAssetsContainLoader(data) {
			continue
		}
		rel, _ := filepath.Rel(root, source)
		queue = append(queue, embeddedCodeWork{payload: embeddedCodePayload{data: data, kind: "dex", source: filepath.ToSlash(rel)}, original: true, scan: false, assets: assets, signers: signers})
	}
	for _, issue := range assetIssues {
		if knownArchiveSources[filepath.ToSlash(issue.Source)] {
			continue
		}
		p.recordCodeRecoveryIssue(issue.Source, issue.Reason, strings.Contains(issue.Reason, "budget"))
	}
	queue = append(queue, p.discoverEmbeddedAssetWork(assets, signers, "", "", 1)...)
	// Static payload decryption: the smali chain (AssetManager.open →
	// SecretKeySpec → Cipher) names the key-derivation method; the bounded
	// micro-emulator evaluates it, probes the encrypted asset, and — on a
	// container magic match — enqueues the decrypted matryoshka below.
	for _, payload := range p.decryptProtectedAssets(root) {
		if payload.kind == "dex" {
			artifact := p.recordEmbeddedCodeArtifact(payload, "", 1)
			payload.source = "recovered_code/" + artifact.SHA256 + ".dex"
		}
		queue = append(queue, embeddedCodeWork{payload: payload, depth: 1, scan: true, assets: assets, signers: signers})
	}
	// Offline container recovery (XOR/zlib transforms keyed by the app's own
	// byte-array constants): recovered second stages join the same queue so
	// their DEX/native code gets the full recursive scan instead of a
	// manifest-only summary.
	for _, payload := range p.recoverEncryptedPayloads() {
		p.codeRecoverySummary().DecryptedPayloads++
		queue = append(queue, embeddedCodeWork{payload: payload, depth: 1, scan: true, assets: assets, signers: signers})
	}
	// Staged-asset stream recovery (per-byte transform read out of the stub's
	// smali, then GZIP): the InMemoryDexClassLoader image and the dropper APK
	// inside the staging manifest join the same recursive queue.
	for _, payload := range p.recoverStagedAssetStreams() {
		p.codeRecoverySummary().DecryptedPayloads++
		queue = append(queue, embeddedCodeWork{payload: payload, depth: 1, scan: true, assets: assets, signers: signers})
	}
	seen := make(map[string]bool)
	processed, bytesProcessed := 0, 0
	var assetStages []embeddedStaticAssetWork
	for len(queue) > 0 {
		if ctx.Err() != nil {
			p.recordCodeRecoveryIssue("embedded code", ctx.Err().Error(), true)
			break
		}
		if scanCtx.Err() != nil {
			p.recordCodeRecoveryIssue("embedded code", "recovery scan budget exhausted; remaining containers were not scanned", true)
			break
		}
		work := queue[0]
		// Drop the processed slot before reslicing. Otherwise each consumed
		// work item keeps its potentially large payload reachable through the
		// queue's backing array until this entire recovery phase returns.
		queue[0] = embeddedCodeWork{}
		queue = queue[1:]
		sum := sha256.Sum256(work.payload.data)
		hash := hex.EncodeToString(sum[:])
		if seen[work.payload.kind+":"+hash] {
			continue
		}
		seen[work.payload.kind+":"+hash] = true
		if work.depth > embeddedCodeMaxDepth || processed >= embeddedCodeMaxQueuePayloads || bytesProcessed+len(work.payload.data) > embeddedCodeMaxQueueBytes {
			p.recordCodeRecoveryIssue(work.payload.source, "recursive code recovery budget exceeded", true)
			continue
		}
		processed++
		bytesProcessed += len(work.payload.data)
		maxBytes := int64(embeddedCodeMaxBytes)
		maxExpandedBytes := int64(64 << 20)
		maxEntries := 1024
		if work.payload.decrypted {
			maxBytes = decryptorMaxAssetBytes
			maxExpandedBytes = decryptorMaxAssetBytes
			maxEntries = embeddedAPKAssetMaxEntries
		}
		if work.payload.kind == "apk" {
			maxBytes = embeddedAPKAssetMaxBytes
			maxExpandedBytes = embeddedAPKAssetMaxExpandedBytes
			maxEntries = embeddedAPKAssetMaxEntries
		}
		if work.payload.kind == "apk" {
			content, readErr := readEmbeddedAPKBudget(work.payload.data, maxBytes, maxExpandedBytes, maxEntries)
			if readErr != nil {
				p.recordCodeRecoveryIssue(work.payload.source, readErr.Error(), false)
				// Decrypted wrappers may be plain zips around a nested APK —
				// scan for .apk entries and enqueue them for recursion.
				if work.payload.decrypted {
					if nested := findNestedAPKs(work.payload.data, maxBytes); len(nested) > 0 {
						for _, np := range nested {
							np.source = work.payload.source + "!/" + np.source
							queue = append(queue, embeddedCodeWork{payload: np, depth: work.depth + 1, scan: true})
						}
						continue
					}
				}
				continue
			}
			// The container itself counts as a recovered APK payload — its
			// children (DEX/native) are recorded separately below, but the
			// "Recovered code" header must show the APK stage too.
			p.recordEmbeddedCodeArtifact(work.payload, work.parent, work.depth)
			for _, issue := range content.resourceIssues {
				p.recordCodeRecoveryIssue(work.payload.source+"!/"+issue.Source, issue.Reason, strings.Contains(issue.Reason, "budget"))
			}
			p.recoverEmbeddedMetadataAssets(scanCtx, work.payload.source+"!/", content.assets)
			resources := p.scanEmbeddedAPKResources(scanCtx, work.payload.source, content.resources, content.resourceFiles)
			p.scanEmbeddedManifest(scanCtx, content.manifest, work.payload.source, resources)
			if content.archive != nil {
				unit := &types.AnalysisResult{Run: &types.RunMetadata{APKArchive: content.archive}}
				for _, item := range apkArchiveObservations(unit) {
					if item.RuleID != apkArchiveAnomaliesRule && item.RuleID != archiveMalformedZIP64RecoveryRule && item.RuleID != archiveEmptyZIP64RecoveryRule {
						continue
					}
					path := work.payload.source + "!/APK central directory"
					fa := p.result.Files[path]
					if fa == nil {
						fa = &types.FileAnalysis{Path: path}
						p.result.Files[path] = fa
					}
					category := types.CategoryMalware
					if item.RuleID == archiveMalformedZIP64RecoveryRule || item.RuleID == archiveEmptyZIP64RecoveryRule {
						category = types.CategoryAntiAnalysis
					}
					match := newMatch(category, path, 0, item.Description, item.Title, false)
					match.Severity = types.ParseSeverity(item.Severity)
					match.Metadata = map[string]string{"rule_id": item.RuleID, "finding_kind": string(item.Kind), "title": item.Title}
					match.Explanation = item.Explanation
					fa.Matches = append(fa.Matches, match)
				}
			}
			if len(content.signers) == 0 {
				content.signers = work.signers
			}
			joinEmbeddedStaticStage(content.dex)
			for _, payload := range content.dex {
				// Preserve the validated recovery provenance and its bounded
				// whole-app class budget across APK -> DEX queue expansion.
				payload.decrypted = work.payload.decrypted
				payload.source = work.payload.source + "!/" + payload.source
				artifact := p.recordEmbeddedCodeArtifact(payload, hash, work.depth+1)
				payload.source = "recovered_code/" + artifact.SHA256 + ".dex"
				queue = append(queue, embeddedCodeWork{payload: payload, parent: hash, depth: work.depth + 1, scan: true, assets: content.assets, signers: content.signers})
			}
			for _, payload := range content.native {
				payload.source = work.payload.source + "!/" + payload.source
				// Keep the owning APK, ABI and library identity for native
				// correlations; the recovery artifact records the saved file.
				p.recordEmbeddedCodeArtifact(payload, hash, work.depth+1)
				queue = append(queue, embeddedCodeWork{payload: payload, parent: hash, depth: work.depth + 1, scan: true})
			}
			queue = append(queue, p.discoverEmbeddedAssetWork(content.assets, content.signers, hash, work.payload.source+"!/", work.depth+1)...)
			continue
		}
		if work.payload.kind == "elf" {
			p.scanEmbeddedNative(work.payload)
			continue
		}
		if work.payload.kind != "dex" {
			continue
		}
		index, err := p.embeddedStageIndex(scanCtx, work)
		if err != nil {
			p.recordCodeRecoveryIssue(work.payload.source, err.Error(), strings.Contains(err.Error(), "budget"))
			continue
		}
		// The recovered DEX container itself counts toward "Recovered code"
		// (its classes are counted below; dedupe keeps repeats harmless).
		if work.scan || work.parent != "" || work.depth > 0 {
			p.recordEmbeddedCodeArtifact(work.payload, work.parent, work.depth)
		}
		if work.scan {
			if work.depth == 1 && work.parent == "" {
				p.recordRecoveredComponents(index, components())
			}
			indexCtx, indexCancel := context.WithTimeout(scanCtx, embeddedContainerScanBudget)
			p.scanEmbeddedDEXIndex(indexCtx, index, work)
			indexCancel()
		} else if p.config.EnableDeobfuscation {
			var endpointDecoders map[string]string
			if p.config.DeobfuscationOptions.EnableStringDec {
				endpointDecoders = embeddedEndpointDecoders(index)
			}
			for _, unit := range index.classes {
				if scanCtx.Err() != nil {
					break
				}
				view, folds := foldEmbeddedStringCalls(scanCtx, index, unit)
				view, prefixFolds := foldEmbeddedStringPrefixes(scanCtx, index, unit, view)
				folds = append(folds, prefixFolds...)
				if len(folds) == 0 && !classCallsEndpointDecoder(unit.class, endpointDecoders) {
					continue
				}
				job := FileJob{Path: index.source, RelPath: unit.path, Type: types.FileTypeSmali, Size: int64(len(view))}
				if len(folds) == 0 && !unit.signaturesOnly {
					// The index parse covers these exact bytes; reuse it instead
					// of paying for a second identical SmaliParser.Parse.
					job.ParsedClass, job.ParsedLines = unit.class, unit.lines
				}
				analysis := p.processContent(ctx, job, view)
				if analysis == nil {
					continue
				}
				analysis.Type = types.FileTypeDex
				analysis.Hash = index.hash
				p.attachEmbeddedFolds(analysis, unit, folds)
				p.recordAndRescanEmbeddedEndpointPools(ctx, analysis, unit.class, endpointDecoders, job)
				p.replaceEmbeddedAnalysis(analysis)
			}
		}
		if index.foldBudgeted {
			p.recordCodeRecoveryIssue(index.source, "constant folding budget exceeded", true)
		}
		payloads, candidate, recoveryErr := recoverEmbeddedFeedbackDEX(index.classes)
		// Stage-3 containers hidden in fill-array-data constant pools (the
		// observed b.apk stub declared the RAT components while its 7-class
		// DEX carried 1.1 MB of payload arrays loaded through
		// DexClassLoader): reassemble the arrays and validate by magic.
		payloads = append(payloads, recoverRawArrayContainers(work.payload.data, index.source)...)
		if candidate && !p.config.EnableDeobfuscation {
			p.recordCodeRecoveryIssue(work.payload.source, "embedded code recovery disabled by the selected analysis profile", false)
			continue
		}
		if recoveryErr != nil {
			p.recordCodeRecoveryIssue(work.payload.source, recoveryErr.Error(), false)
		}
		if p.config.EnableDeobfuscation {
			// Data assets cannot consume the code-container scan's deadline.
			// Resolve them after every available container has been inspected.
			assetStages = append(assetStages, embeddedStaticAssetWork{index: index, work: work})
			payloads = append(payloads, embeddedCipherAssets(index.classes, work.assets)...)
			payloads = append(payloads, embeddedXORAssets(index.classes, work.assets)...)
			native, _, nativeErr := recoverEmbeddedNative(ctx, index, work.signers)
			if nativeErr != nil {
				p.recordCodeRecoveryIssue(index.source, nativeErr.Error(), index.foldBudgeted)
			}
			payloads = append(payloads, native...)
			if index.foldBudgeted {
				p.recordCodeRecoveryIssue(index.source, "constant folding budget exceeded", true)
			}
		}
		// Recovered containers can repeat the outer packer's staged-asset
		// protocol with their own loader classes (observed: the b.apk stub
		// opens assets/IKVvNKUuus with a fresh byte transform and writes
		// payload_N.dex files for DexClassLoader). The loader classes only
		// exist after this container's scan, so run the staged-reader
		// detection against THIS index with the container's own assets.
		for _, payload := range recoverEmbeddedStagedStreams(index, work.assets, work.payload.source) {
			artifact := p.recordEmbeddedCodeArtifact(payload, index.hash, work.depth+1)
			payload.source = "recovered_code/" + artifact.SHA256 + payloadSuffix(payload.kind)
			queue = append(queue, embeddedCodeWork{payload: payload, parent: index.hash, depth: work.depth + 1, scan: true, assets: work.assets, signers: work.signers})
		}
		for _, payload := range payloads {
			artifact := p.recordEmbeddedCodeArtifact(payload, index.hash, work.depth+1)
			ext := ".dex"
			if payload.kind == "apk" {
				ext = ".apk"
			}
			if payload.kind == "elf" {
				ext = ".so"
			}
			payload.source = "recovered_code/" + artifact.SHA256 + ext
			queue = append(queue, embeddedCodeWork{payload: payload, parent: index.hash, depth: work.depth + 1, scan: true, assets: work.assets, signers: work.signers})
		}
	}
	p.processStaticAssetStages(ctx, assetStages)
	if summary := p.result.CodeRecovery; summary != nil {
		summary.UnresolvedComponents = unresolvedManifestComponents(p.analyzedClasses, components())
		logger.Info("Embedded code recovery", "dex", summary.DEXPayloads, "native", summary.NativePayloads, "classes", summary.RecoveredClasses, "unresolved", summary.UnresolvedSources)
		p.result.Coverage.AnalyzedClasses = int(p.stats.ClassesAnalyzed.Load())
		p.result.Coverage.AnalyzedMethods = int(p.stats.MethodsAnalyzed.Load())
		p.result.Coverage.AnalysisUnits = int(p.stats.AnalysisUnits.Load())
		p.result.Coverage.FindingsBearing = int(p.stats.FindingsBearing.Load())
	}
}

func isEmbeddedAssetPath(rel string) bool {
	normalized := strings.ToLower(strings.ReplaceAll(rel, "\\", "/"))
	return strings.HasPrefix(normalized, "assets/")
}

func (p *Pipeline) scanEmbeddedManifest(ctx context.Context, data []byte, source string, resources ...*axml.ResourceTable) {
	manifest, err := axml.Decode(data)
	if err != nil {
		manifest, err = axml.DecodePlainXML(data)
	}
	if err != nil || manifest == nil || len(manifest.XMLBytes) == 0 {
		p.recordCodeRecoveryIssue(source, "embedded manifest could not be decoded", false)
		return
	}
	if len(resources) > 0 {
		axml.ResolveManifest(manifest, resources[0])
	}
	p.result.RecoveredManifests = append(p.result.RecoveredManifests, manifest.XMLBytes)
	job := FileJob{Path: source, RelPath: source + "!/AndroidManifest.xml", Type: types.FileTypeXML, Size: int64(len(manifest.XMLBytes)), ForceAppCode: true}
	if analysis := p.processContent(ctx, job, manifest.XMLBytes); analysis != nil {
		// ResolveManifest intentionally preserves symbolic references in XML
		// for rebuilding. The display label must use this APK's decoded table;
		// a filesystem lookup at the virtual source cannot resolve its values.
		if len(resources) > 0 && resources[0] != nil {
			label := manifest.Application.Label
			if ref, symbolic := strings.CutPrefix(label, "@"); symbolic {
				if typ, name, ok := strings.Cut(ref, "/"); ok {
					if resolved := resources[0].ResolveByName(typ, name); resolved != "" {
						label = resolved
					}
				}
			}
			if label != "" && !strings.HasPrefix(label, "@") {
				for i := range analysis.Matches {
					match := &analysis.Matches[i]
					if match.Category == types.CategoryManifestInfo && match.Context == "Application label" {
						match.Pattern, match.Text = label, label
						match.ResolvedContext = "resolved from the owning APK resources.arsc"
					}
				}
			}
		}
		// Embedded manifests are already bounded by APK recovery. Keep a larger
		// source window than the generic XML worker so stage-specific graph and
		// SDK/service checks see this manifest rather than the outer one.
		const maxRecoveredManifestContext = 1 << 20
		if analysis.XMLData == nil {
			analysis.XMLData = &types.XMLAnalysis{}
		}
		if len(manifest.XMLBytes) <= maxRecoveredManifestContext {
			analysis.XMLData.ManifestSource = string(manifest.XMLBytes)
			analysis.XMLData.ManifestSourceTruncated = false
		} else {
			analysis.XMLData.ManifestSource = ""
			analysis.XMLData.ManifestSourceTruncated = true
		}
		if manifest.InvalidAttributeNames > 0 {
			match := newMatch(types.CategoryAntiAnalysis, job.RelPath, 1, "Non-XML binary attribute names attempted to inject markup into the decoded manifest; invalid names were rendered as inert placeholders while original AXML data remains in the recovered APK.", "AXML attribute-name injection", false)
			match.Severity = types.SeverityMedium
			match.Metadata = map[string]string{"rule_id": "android.axml.attribute_name_injection", "finding_kind": "malware", "title": "AXML attribute-name injection"}
			analysis.Matches = append(analysis.Matches, match)
		}
		p.collectResult(analysis)
	}
}

func (p *Pipeline) scanEmbeddedNative(payload embeddedCodePayload) {
	scan, ok := apkloader.AnalyzeNativeGo(payload.data)
	if !ok || scan == nil || scan.Verdict == "parse-error" {
		p.recordCodeRecoveryIssue(payload.source, "recovered native image could not be scanned", false)
		return
	}
	analysis := types.NewFileAnalysis(payload.source, types.FileTypeUnknown, int64(len(payload.data)))
	analysis.IsAppCode = true
	inspectNativeContext(payload.data, analysis)
	// Publish the native findings' evidence into the rule-engine string pool:
	// the black-screen RAT combo keys on shell strings that live only inside
	// the native image (observed: "/data/local/tmp", "deployagent",
	// "chmod 777" inside libadb.so — nowhere in the DEX constant pool).
	for _, native := range scan.Findings {
		// A JNI namespace or SNI brand is attribution, and must not supply a
		// generic wallet-targeting string to behavioral combo rules.
		if native.ID == "brand_reference" || native.ID == "jni_namespace" {
			continue
		}
		for _, text := range []string{native.Evidence, native.Title, native.Description} {
			text = strings.TrimSpace(text)
			if text != "" && len(text) <= 512 {
				analysis.RecoveredStrings = append(analysis.RecoveredStrings, text)
			}
		}
	}
	hash := sha256.Sum256(payload.data)
	analysis.Hash = hex.EncodeToString(hash[:])
	report := types.MachineCodeReport{GeneratedAt: time.Now(), EngineVersion: scan.ScannerVersion, Target: payload.source, Size: int64(len(payload.data)), Format: scan.TargetFormat, Arch: scan.TargetArch, Score: scan.Score, Verdict: scan.Verdict,
		Hardening:  types.MachineCodeHardening{NX: scan.Hardening.NX, PIE: scan.Hardening.PIE, Relro: scan.Hardening.Relro, StackCanary: scan.Hardening.StackCanary, FortifySource: scan.Hardening.FortifySource, Stripped: scan.Hardening.Stripped, WxSections: scan.Hardening.WxSections},
		Statistics: types.MachineCodeStatistics{BySeverity: make(map[string]int), ByCategory: make(map[string]int)}}
	for _, native := range scan.Findings {
		report.Findings = append(report.Findings, types.MachineCodeFinding{RuleID: "native." + native.ID, Category: native.Category, Assessment: native.Assessment, Severity: native.Severity, Confidence: native.Confidence, Title: native.Title, Description: native.Description, Evidence: native.Evidence, EvidenceItems: apkloader.NativeContextEvidence(native.ContextReferences, payload.source), CWE: native.CWE, Remediation: native.Remediation, FileOffset: native.FileOffset})
		report.Statistics.TotalFindings++
		report.Statistics.BySeverity[native.Severity]++
		report.Statistics.ByCategory[native.Category]++
		kind := "inventory"
		if native.Assessment == "hardening" {
			kind = "hardening"
		}
		if native.Assessment == "behavior" {
			kind = "malware"
		}
		if native.ID == "c2_rat_profile" || native.ID == "elf_trailing_overlay" {
			kind = "malware"
		}
		match := newMatch(types.Category("NATIVE_"+strings.ToUpper(native.Category)), payload.source, 0, native.Title, native.Description, false)
		match.Metadata = map[string]string{"finding_kind": kind, "rule_id": "native." + native.ID, "recovered_artifact_sha256": analysis.Hash, "native_assessment": native.Assessment}
		if native.ID == "c2_rat_profile" || native.ID == "elf_trailing_overlay" || native.ID == nativeADBGrantID {
			match.Metadata["title"] = native.Title
			match.Context = native.Description
			match.Evidence = apkloader.NativeContextEvidence(native.ContextReferences, payload.source)
			if len(match.Evidence) == 0 {
				match.Evidence = append(match.Evidence, finding.NewEvidence("native_static_measurement", "ELF structural measurement", native.Evidence, finding.Location{File: payload.source}))
			}
			switch native.Severity {
			case "high":
				match.Severity = types.SeverityHigh
			case "medium":
				match.Severity = types.SeverityMedium
			}
		}
		match.ResolvedContext = "recovered native ELF; static analysis"
		analysis.Matches = append(analysis.Matches, match)
	}
	p.result.MachineCodeReports = append(p.result.MachineCodeReports, report)
	if p.config.OutputDir != "" {
		if encoded, err := json.MarshalIndent(report, "", "  "); err == nil {
			if dir, dirErr := embeddedOutputDirectory(p.config.OutputDir); dirErr == nil {
				_ = writeEmbeddedCodeFile(filepath.Join(dir, analysis.Hash+".native.json"), encoded)
			}
		}
	}
	p.collectResult(analysis)
}

func (p *Pipeline) recordEmbeddedCodeArtifact(payload embeddedCodePayload, parent string, depth int) types.RecoveredArtifact {
	artifact := newRecoveredArtifact(payload.kind, payload.data, payload.method, 0, depth, "").artifact
	artifact.Status = "verified"
	artifact.SourceProofKind = "static_code_reconstruction"
	artifact.Metadata = map[string]string{"source_path": payload.source, "parent_sha256": parent, "algorithm": payload.algorithm, "execution": "not executed"}
	artifact.Fragments = payload.fragments
	summary := p.codeRecoverySummary()
	for _, prior := range summary.Artifacts {
		if prior.Kind == artifact.Kind && prior.SHA256 == artifact.SHA256 {
			return prior
		}
	}
	if payload.kind == "apk" {
		artifact.APKSigning = apkloader.InspectAPKSigningBytes(payload.data)
	}
	if p.config.OutputDir != "" {
		ext := ".dex"
		if payload.kind == "elf" {
			ext = ".so"
		}
		if payload.kind == "apk" {
			ext = ".apk"
		}
		if dir, dirErr := embeddedOutputDirectory(p.config.OutputDir); dirErr == nil {
			path := filepath.Join(dir, artifact.SHA256+ext)
			if writeErr := writeEmbeddedCodeFile(path, payload.data); writeErr == nil {
				artifact.Metadata["local_path"] = path
			}
		}
	}
	summary.Artifacts = append(summary.Artifacts, artifact)
	summary.Bytes += int64(len(payload.data))
	switch payload.kind {
	case "dex":
		summary.DEXPayloads++
	case "apk":
		summary.APKPayloads++
	case "elf":
		summary.NativePayloads++
	}
	return artifact
}

func embeddedOutputDirectory(outputDir string) (string, error) {
	dir := filepath.Join(outputDir, "recovered_code")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("recovered code output directory is not a regular directory")
	}
	return dir, nil
}

func writeEmbeddedCodeFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if existing, readErr := readEmbeddedCodeFile(path, embeddedCodeMaxBytes); readErr == nil && bytes.Equal(existing, data) {
			return nil
		}
		return err
	}
	_, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// embeddedClassScan is the pure output of scanning one recovered class. The
// commit step (deferred detectors, collectResultMode, endpoint pools, shared
// counters) mutates pipeline maps without locks and stays on the caller's
// goroutine.
type embeddedClassScan struct {
	// dispatched is false once the budget stopped the scan before this class.
	dispatched bool
	// sdk marks vendored classes, which are classified instead of deep-scanned.
	sdk      bool
	job      FileJob
	analysis *types.FileAnalysis
	folds    []embeddedFold
	// view is the content the class was scanned with (the class text, or its
	// constant-folded form); the deferred detectors read it in the commit step.
	view []byte
}

// scanEmbeddedDEXClasses runs the detector-heavy part of the recovered DEX
// scan on a worker pool. Classes are dispatched in scan order and committed by
// the caller in that same order, so findings do not depend on scheduling: work
// that reads APK-wide state built by earlier files (order-stateful detectors)
// is left to the commit step. Only pure work happens here — constant folding
// and processContent, which the ordinary DEX workers already run concurrently.
func (p *Pipeline) scanEmbeddedDEXClasses(ctx context.Context, index *embeddedCodeIndex, work embeddedCodeWork) []embeddedClassScan {
	scans := make([]embeddedClassScan, len(index.classes))
	workers := min(p.effectiveWorkerCount(), runtime.GOMAXPROCS(0), len(index.classes))
	if workers < 1 {
		return scans
	}
	scanUnit := func(i int) (scan embeddedClassScan) {
		defer func() {
			if r := recover(); r != nil {
				name := ""
				if class := index.classes[i].class; class != nil {
					name = class.Name
				}
				logger.Error("Recovered DEX class scan panic recovered",
					"file", index.source, "class", name,
					"panic", r, "stack", string(debug.Stack()),
				)
				p.stats.ErrorCount.Add(1)
				p.stats.ParseFailed.Add(1)
				scan = embeddedClassScan{dispatched: true}
			}
		}()
		unit := index.classes[i]
		path := work.payload.source + "#code/" + strings.Trim(strings.ReplaceAll(unit.class.Name, ".", "/"), "L;") + ".smali"
		// Vendored SDK classes are classified, not deep-scanned: they consume
		// no detector/budget time, so the per-container budget covers the
		// payload classes (the checker round F observed 1261 app classes
		// starved by androidx analysis).
		clsPath := filter.EmbeddedClassificationPath(path)
		if classification := p.filter.ClassifyForPipeline(clsPath); !classification.IsAppCode {
			return embeddedClassScan{dispatched: true, sdk: true}
		}
		job := FileJob{Path: work.payload.source, RelPath: path, Type: types.FileTypeSmali, Size: int64(len(unit.ir)),
			DeferOrderStatefulDetectors: true}
		view, folds := unit.ir, []embeddedFold(nil)
		if p.config.EnableDeobfuscation {
			view, folds = foldEmbeddedStringCalls(ctx, index, unit)
			var prefixFolds []embeddedFold
			view, prefixFolds = foldEmbeddedStringPrefixes(ctx, index, unit, view)
			folds = append(folds, prefixFolds...)
		}
		if len(folds) == 0 && !unit.signaturesOnly {
			// The index parse covers these exact bytes; reuse it instead of
			// paying for a second identical SmaliParser.Parse per class.
			job.ParsedClass, job.ParsedLines = unit.class, unit.lines
		}
		return embeddedClassScan{dispatched: true, job: job, analysis: p.processContent(ctx, job, view), folds: folds, view: view}
	}
	jobs := make(chan int, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				scans[i] = scanUnit(i)
			}
		}()
	}
	for i := range index.classes {
		if ctx.Err() != nil {
			break
		}
		// Backpressure: never more than the pool depth in flight, so a budget
		// stop leaves at most `workers` classes to drain and peak memory stays
		// close to the sequential scan.
		select {
		case jobs <- i:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return scans
		}
	}
	close(jobs)
	wg.Wait()
	return scans
}

func (p *Pipeline) scanEmbeddedDEXIndex(ctx context.Context, index *embeddedCodeIndex, work embeddedCodeWork) {
	summary := p.codeRecoverySummary()
	coverage := &types.RecoveredDEXAnalysis{TotalClasses: len(index.classes)}
	for i := range summary.Artifacts {
		artifact := &summary.Artifacts[i]
		if artifact.Kind == "dex" && artifact.SHA256 == index.hash {
			artifact.DEXAnalysis = coverage
			break
		}
	}
	p.recordMediaLoaderTargets(index)
	p.recordEmbeddedDownloadRoutes(ctx, index)
	var endpointDecoders map[string]string
	if p.config.EnableDeobfuscation && p.config.DeobfuscationOptions.EnableStringDec {
		endpointDecoders = embeddedEndpointDecoders(index)
	}
	// Scan order decides what the per-container budget covers. The observed
	// dropped DEX interleaves the payload with ~2000 androidx/support classes
	// that the budget would otherwise exhaust first — put likely-SDK classes
	// last so the payload (com.shell.a.*, com.daily.helperturbo.*) is
	// analyzed even when the container scan stops early.
	sort.SliceStable(index.classes, func(i, j int) bool {
		return embeddedClassScanPriority(index.classes[i].class.Name) <
			embeddedClassScanPriority(index.classes[j].class.Name)
	})
	scans := p.scanEmbeddedDEXClasses(ctx, index, work)
	scanned := 0
	for i := range index.classes {
		unit := index.classes[i]
		scan := scans[i]
		if !scan.dispatched {
			break
		}
		scanned++
		path := work.payload.source + "#code/" + strings.Trim(strings.ReplaceAll(unit.class.Name, ".", "/"), "L;") + ".smali"
		if scan.sdk {
			if p.androidCodeIndex == nil {
				p.androidCodeIndex = make(map[string]*types.FileAnalysis)
			}
			p.androidCodeIndex[path] = &types.FileAnalysis{Path: path, Hash: index.hash, IsLibrary: true, SmaliClass: unit.class}
			coverage.SDKClassesSkipped++
			coverage.AnalyzedClasses++
			continue
		}
		analysis := scan.analysis
		if analysis == nil {
			continue
		}
		folds := scan.folds
		job := scan.job
		analysis.Type = types.FileTypeDex
		analysis.Hash = index.hash
		// Order-stateful detectors run here, in class order, so their APK-wide
		// state (seen subclasses, running counters) matches a sequential scan.
		p.runDeferredDetectors(&FileDetectContext{
			Ctx:          ctx,
			Path:         job.RelPath,
			Content:      scan.view,
			ContentLower: bytes.ToLower(scan.view),
			LineOffsets:  analysis.LineOffsets,
			IsAppCode:    analysis.IsAppCode,
			FileType:     job.Type,
			Job:          job,
			Class:        analysis.SmaliClass,
		}, analysis)
		p.attachEmbeddedFolds(analysis, unit, folds)
		p.recordAndRescanEmbeddedEndpointPools(ctx, analysis, unit.class, endpointDecoders, job)
		for i := range analysis.Matches {
			if analysis.Matches[i].Metadata == nil {
				analysis.Matches[i].Metadata = make(map[string]string)
			}
			analysis.Matches[i].Metadata["recovered_artifact_sha256"] = index.hash
			analysis.Matches[i].Metadata["parent_artifact_sha256"] = work.parent
			analysis.Matches[i].ResolvedContext = "recovered embedded DEX"
		}
		p.stats.ClassesAnalyzed.Add(1)
		p.stats.MethodsAnalyzed.Add(int64(len(unit.class.Methods)))
		coverage.AnalyzedClasses++
		coverage.AnalyzedMethods += len(unit.class.Methods)
		// Retain quiet app classes: the recovered containers are what the
		// behavior matrices reconcile against their manifests.
		p.collectResultMode(analysis, true)
	}
	summary.RecoveredClasses += coverage.AnalyzedClasses
	summary.RecoveredMethods += coverage.AnalyzedMethods
	if err := ctx.Err(); err != nil {
		// Budgeted stop: name what was actually covered instead of a bare
		// "context deadline exceeded" (observed: 6565 of 6668 classes scanned
		// when the container scan ran into the global analysis timeout).
		p.recordCodeRecoveryIssue(index.source,
			fmt.Sprintf("recovered-code scan stopped early (%s): scanned %d of %d classes",
				err, scanned, len(index.classes)), true)
	}
}
