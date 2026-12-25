package apkloader

import (
	"mega-analyzer/pkg/internal/appconfig"

	"archive/zip"
	"bytes"
	"cmp"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/apkloader/obb"
	"mega-analyzer/pkg/internal/apkzip"
	"mega-analyzer/pkg/internal/boundedfile"
	"mega-analyzer/pkg/internal/configs"
	"mega-analyzer/pkg/internal/jarloader"
	"mega-analyzer/pkg/internal/types"
	"os"
	pathpkg "path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	maxExtractSize = 5 * 1024 * 1024 * 1024
	maxSingleFile  = 3 * 1024 * 1024 * 1024
	maxFileCount   = 200_000
	maxZipRatio    = 10000.0
	maxXMLBytes    = 64 << 20
	maxARSCBytes   = 256 << 20
	// incompressibleEntryMinBytes is the uncompressed size from which a
	// Deflate entry that did not shrink is worth reporting; below it the
	// format's own header and trailer explain the growth.
	incompressibleEntryMinBytes = 64 << 10
	// heuristicScanLimit caps bytes read per artifact during pattern scanning.
	// Injected payloads and loaders front-load their code, so 4 MB
	// covers the relevant region without reading entire large files.
	heuristicScanLimit = 4 * 1024 * 1024
	maxAuditFiles      = 50_000
)

// AnalysisPolicy controls how PrepareInput reacts to findings.
type AnalysisPolicy struct {
	// FailOnHighRisk aborts PrepareInput when any HIGH_RISK finding is recorded.
	FailOnHighRisk bool
	// FailOnSuspect aborts PrepareInput on SUSPECT or higher.
	FailOnSuspect bool
}

// DefaultPolicy вЂ” collect findings, never abort. Callers inspect GetFindings().
var DefaultPolicy = AnalysisPolicy{}

// suspiciousPatterns are heuristic byte sequences found in malicious
// runtime artifacts. These are indicators, not verdicts.
// Binary files will produce false positives вЂ” all results are SUSPECT
// until manually triaged.
var suspiciousPatterns = [][]byte{
	[]byte("Runtime.getRuntime().exec"),
	[]byte("/system/bin/sh"),
	[]byte("su -c"),
	[]byte("pm install"),
	[]byte("reverse_tcp"),
	[]byte("meterpreter"),
	[]byte("metasploit"),
	[]byte("keylogger"),
	[]byte("android.permission.SEND_SMS"),
	[]byte("android.permission.READ_SMS"),
	[]byte("chmod 777"),
}

// Extractor handles extraction, decompilation, and artifact analysis.
type Extractor struct {
	stateMu       sync.Mutex
	TempDir       string
	Policy        AnalysisPolicy
	Warnings      []string
	Findings      []types.ArtifactFinding
	DoNotCompress map[string]bool    // extensions stored uncompressed in original APK
	UnknownFiles  []string           // files outside res/, assets/, smali/, dex, manifest
	Meta          *APKMeta           // populated during extraction
	NativeSoPaths []string           // cached paths to .so files found during extraction
	CrackPoints   []types.CrackPoint // license/premium/tamper gates from JAR & native scans
	nativeData    map[string][]byte  // bytes scanned by analyzeNativeSo, reused by runWeaponization
	// Byte-reference IDs actually emitted by the native scanner, indexed by
	// source path so artifact deduplication never scans the findings corpus.
	nativeStringReferences map[string]map[string]bool
	// seenNumericPin dedupes native numeric-literal findings across ABI copies
	// of the same library: a string is a property of the binary, not of each
	// lib/<abi>/ variant.
	seenNumericPin      map[string]bool
	skippedAPKResources int
	skippedAPKEntries   int
}

func NewExtractor() *Extractor {
	return &Extractor{
		TempDir:       os.TempDir(),
		Policy:        DefaultPolicy,
		Warnings:      make([]string, 0),
		Findings:      make([]types.ArtifactFinding, 0),
		DoNotCompress: make(map[string]bool),
		UnknownFiles:  make([]string, 0),
	}
}

// resetState clears accumulated findings and warnings before each run.
func (e *Extractor) resetState() {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	e.Warnings = e.Warnings[:0]
	e.Findings = e.Findings[:0]
	e.DoNotCompress = make(map[string]bool)
	e.UnknownFiles = e.UnknownFiles[:0]
	e.Meta = nil
	e.NativeSoPaths = e.NativeSoPaths[:0]
	e.CrackPoints = e.CrackPoints[:0]
	e.nativeData = nil
	e.nativeStringReferences = nil
	e.seenNumericPin = nil
	e.skippedAPKResources = 0
	e.skippedAPKEntries = 0
}

func (e *Extractor) PrepareInput(ctx context.Context, inputPath string) (string, error) {
	return e.PrepareInputWithOptions(ctx, inputPath, PrepareOptions{})
}

// PrepareOptions controls analysis-only extraction. DecodeAPK is the sole API
// that performs DEX-to-Smali materialisation.
type PrepareOptions struct {
	SkipInvalidAPKResources bool
	// InspectSplitBase, if set, receives the selected base's original APK
	// file and its slash-separated bundle path after a successful merge.
	// The file is only available during this call. Ordinary APKs with an
	// embedded APK do not trigger it.
	InspectSplitBase func(apkPath, memberPath string)
}

func (e *Extractor) PrepareInputWithOptions(ctx context.Context, inputPath string, opts PrepareOptions) (string, error) {
	e.resetState()
	if err := ctx.Err(); err != nil {
		return "", err
	}

	inputType, err := DetectInputType(inputPath)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	var result string

	switch inputType {
	case InputTypeSmaliFolder:
		result = inputPath

	case InputTypeCacheFolder:
		e.analyzeArtifacts(inputPath)
		result = inputPath

	case InputTypeRenPyProject:
		// Scan the game folder in place: pipeline classification now
		// knows .rpa/.rpy/.rpyc/.icns artifacts inside it.
		result = inputPath

	case InputTypeRenPyArchive, InputTypeICNSFile:
		result, err = e.stageGameArtifact(ctx, inputPath)

	case InputTypeAPKFile:
		result, err = e.extractZipBundle(ctx, inputPath, "extract_apk", opts)

	case InputTypeDEXFile:
		result, err = e.decompileDEX(ctx, inputPath)

	case InputTypeArchiveFile:
		// Analysis of a bundle (zip/jar/xapk-style container) gets the same
		// partial-extraction tolerance as an APK: one corrupt entry must
		// not abort the whole scan when readable code survives elsewhere.
		result, err = e.extractZipBundle(ctx, inputPath, "extract_archive", opts)

	case InputTypePatchFile:
		result, err = e.analyzePatch(ctx, inputPath)

	default:
		return "", &LoaderError{Op: "prepare", Path: inputPath, err: errUnknownFormat}
	}

	if err != nil {
		return "", err
	}

	if e.SkippedAPKResources() == 0 {
		e.runWeaponization(result)
	} else {
		e.stateMu.Lock()
		e.nativeData = nil
		e.stateMu.Unlock()
	}

	if policyErr := e.applyPolicy(inputPath); policyErr != nil {
		return "", policyErr
	}

	return result, nil
}

// applyPolicy checks collected findings against the configured policy.
func (e *Extractor) applyPolicy(inputPath string) error {
	if !e.Policy.FailOnHighRisk && !e.Policy.FailOnSuspect {
		return nil
	}
	for _, f := range e.Findings {
		if e.Policy.FailOnHighRisk && f.Severity == types.SeverityHigh {
			return &LoaderError{
				Op:   "policy",
				Path: inputPath,
				err:  fmt.Errorf("HIGH_RISK artifact: %s вЂ” %s", f.Path, f.Reason),
			}
		}
		if e.Policy.FailOnSuspect &&
			(f.Severity == types.SeverityMedium || f.Severity == types.SeverityHigh) {
			return &LoaderError{
				Op:   "policy",
				Path: inputPath,
				err:  fmt.Errorf("SUSPECT artifact: %s вЂ” %s", f.Path, f.Reason),
			}
		}
	}
	return nil
}

func (e *Extractor) extractZipBundle(ctx context.Context, archivePath, op string, opts PrepareOptions) (string, error) {
	tempDir, err := os.MkdirTemp(e.TempDir, "apk_extract_*")
	if err != nil {
		return "", &LoaderError{Op: "mkdir_temp", err: err}
	}

	if err := e.extractZip(ctx, archivePath, tempDir, opts.SkipInvalidAPKResources); err != nil {
		os.RemoveAll(tempDir)
		return "", &LoaderError{Op: op, err: err}
	}

	if isJavaArchiveName(archivePath) {
		e.analyzeJavaArchive(archivePath)
	}

	// Only a bundle without its own manifest contains install-time splits.
	// An APK with assets/base.apk is an outer application carrying a separate
	// nested application; merging it would erase the outer identity and code.
	apkFiles := e.findAPKFiles(tempDir)
	_, manifestErr := os.Stat(filepath.Join(tempDir, "AndroidManifest.xml"))
	if len(apkFiles) >= 1 && os.IsNotExist(manifestErr) {
		e.warn("[merger] detected %d APK file(s) in bundle, merging...", len(apkFiles))
		mergedDir, err := os.MkdirTemp(e.TempDir, "apk_merged_*")
		if err != nil {
			os.RemoveAll(tempDir)
			return "", &LoaderError{Op: "mkdir_temp", err: err}
		}

		merger := NewSplitMerger(e.TempDir)
		var inspectBase func(string)
		if opts.InspectSplitBase != nil {
			inspectBase = func(baseAPK string) {
				if member, err := filepath.Rel(tempDir, baseAPK); err == nil {
					opts.InspectSplitBase(baseAPK, filepath.ToSlash(member))
				}
			}
		}
		if mergeErr := merger.merge(ctx, e, apkFiles, mergedDir, opts.SkipInvalidAPKResources, inspectBase); mergeErr != nil {
			os.RemoveAll(tempDir)
			os.RemoveAll(mergedDir)
			return "", fmt.Errorf("split APK merge failed: %w", mergeErr)
		}

		// Clean up the original extracted split APK files
		os.RemoveAll(tempDir)
		tempDir = mergedDir
	}

	// Split merging can replace the base manifest and add resources. Run the
	// idempotent decoder once more so metadata always reflects the merged tree.
	if err := e.decodeResourcesInPlace(ctx, tempDir); err != nil {
		os.RemoveAll(tempDir)
		return "", &LoaderError{Op: op, Path: archivePath, err: err}
	}
	if err := e.saveApkToolMeta(tempDir); err != nil {
		e.warn("save omnisec-meta.json: %v", err)
	}

	// Analyze cache and patch artifacts inside the extracted tree.
	// APK assets/lib/oat directories are a known hiding spot for
	// injected runtime code that developers rarely review.
	e.analyzeArtifacts(tempDir)

	// React Native / Hermes bytecode bundle scan
	if bundleScan, err := ScanHermesContext(ctx, tempDir); bundleScan != nil {
		e.addFindings(bundleScan.Findings)
		if err != nil {
			e.warn("bundle analysis incomplete: %v", err)
		}
	}

	if hasSmaliFiles(tempDir) {
		return tempDir, nil
	}

	dexFiles := e.findDEXFiles(tempDir)
	if len(dexFiles) > 0 {
		// Analysis consumes classes*.dex directly through the pipeline's
		// in-memory DEX IR. Never materialise Smali here.
		return tempDir, nil
	}

	if hasSupportedAnalysisFiles(tempDir) {
		return tempDir, nil
	}

	os.RemoveAll(tempDir)
	if skipped := e.SkippedAPKEntries(); skipped > 0 {
		return "", &LoaderError{Op: op, Path: archivePath, err: fmt.Errorf("%w (%d entries skipped: corrupt data or unsupported compression)", errArchiveNoSupportedFiles, skipped)}
	}
	return "", &LoaderError{Op: op, Path: archivePath, err: errArchiveNoSupportedFiles}
}

func (e *Extractor) extractZipSafe(ctx context.Context, zipPath, destDir string) error {
	return e.extractZip(ctx, zipPath, destDir, false)
}

func (e *Extractor) extractZip(ctx context.Context, zipPath, destDir string, skipInvalidAPKResources bool) error {
	return e.extractZipWithFiles(ctx, zipPath, destDir, skipInvalidAPKResources, nil)
}

func (e *Extractor) extractZipWithFiles(ctx context.Context, zipPath, destDir string, skipInvalidAPKResources bool, files *[]string) (resultErr error) {
	defer func() {
		switch {
		case errors.Is(resultErr, errZipBomb):
			e.addFinding(zipPath, types.SeverityCritical, "[ARCHIVE_RESOURCE_LIMIT] ZIP extraction limit exceeded; possible ZIP bomb: "+resultErr.Error())
		case errors.Is(resultErr, zip.ErrFormat), errors.Is(resultErr, zip.ErrAlgorithm), errors.Is(resultErr, zip.ErrChecksum):
			e.addFinding(zipPath, types.SeverityHigh, "[ARCHIVE_INVALID_DATA] ZIP headers, compression or checksum are invalid: "+resultErr.Error())
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}

	r, err := apkzip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()
	if r.Recovery.MalformedZIP64Entries > 0 || r.Recovery.EmptyZIP64Entries > 0 {
		artifact := zip64RecoveryArtifact(zipPath, r.Recovery)
		e.addFindings([]types.ArtifactFinding{artifact})
		e.warn("[%s] %s — %s", artifact.Severity, filepath.Base(zipPath), artifact.Description)
	}

	if len(r.File) > maxFileCount {
		return errZipBomb
	}

	destDir, err = filepath.Abs(destDir)
	if err != nil {
		return fmt.Errorf("resolve extraction directory: %w", err)
	}
	jobsList, err := e.planZipExtraction(r.File, destDir, skipInvalidAPKResources)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return err
	}
	defer root.Close()
	for i := range jobsList {
		jobsList[i].path, err = filepath.Rel(destDir, jobsList[i].path)
		if err != nil {
			return err
		}
		if files != nil && !jobsList[i].isDir {
			*files = append(*files, jobsList[i].path)
		}
	}

	var (
		eMu     sync.Mutex
		mkdirMu sync.Mutex
	)
	safeTrackNoCompress := func(ext string) {
		eMu.Lock()
		defer eMu.Unlock()
		e.DoNotCompress[ext] = true
	}
	safeTrackUnknown := func(name string) {
		eMu.Lock()
		defer eMu.Unlock()
		e.UnknownFiles = append(e.UnknownFiles, name)
	}

	workersCount := runtime.NumCPU()
	if workersCount < 4 {
		workersCount = 4
	}
	if workersCount > 16 {
		workersCount = 16
	}
	if workersCount > len(jobsList) {
		workersCount = len(jobsList)
	}

	// Dedicated read handle for fake-encrypted raw reads: independent of the
	// zip.Reader so per-worker reads stay race-free.
	rawFile, rawErr := os.Open(zipPath)
	var rawReader io.ReaderAt
	if rawErr == nil {
		defer rawFile.Close()
		rawReader = rawFile
	}
	jobs := make(chan zipExtractJob, len(jobsList))
	for _, job := range jobsList {
		jobs <- zipExtractJob{file: job.file, path: job.path, isDir: job.isDir, raw: rawReader}
	}
	close(jobs)

	var (
		wg                     sync.WaitGroup
		errOnce                sync.Once
		firstErr               error
		budget                 atomic.Int64
		skippedEncrypted       atomic.Int64
		skippedChecksum        atomic.Int64
		skippedOther           atomic.Int64
		skippedOtherEncrypted  atomic.Int64
		skippedCore            atomic.Int64
		fakeEncryptedRecovered atomic.Int64
		fakeEncryptedNames     []string
		mislabelledRecovered   atomic.Int64
		mislabelledNames       []string
		manifestRecoveredNames []string
	)
	budget.Store(int64(maxExtractSize))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	fail := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			cancel()
		})
	}

	for i := 0; i < workersCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Per-worker reusable 256 KB copy buffer вЂ” avoids io.Copy
			// allocating a fresh 32 KB buffer on every single entry.
			copyBuf := make([]byte, 256*1024)
			for job := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}

				f := job.file
				if job.isDir {
					mkdirMu.Lock()
					mkErr := root.MkdirAll(job.path, 0755)
					mkdirMu.Unlock()
					if mkErr != nil {
						fail(fmt.Errorf("create directory for %q: %w", f.Name, mkErr))
						return
					}
					continue
				}

				recoverable := skipInvalidAPKResources && isAPKResourceEntry(f.Name)
				mkdirMu.Lock()
				err := root.MkdirAll(filepath.Dir(job.path), 0755)
				mkdirMu.Unlock()
				if err != nil {
					fail(fmt.Errorf("create parent for %q: %w", f.Name, err))
					return
				}
				recoverManifest := func() bool {
					if !skipInvalidAPKResources || !isAPKManifestEntry(f.Name) {
						return false
					}
					body, ok := recoverManifestEntry(f, job.raw)
					if !ok {
						return false
					}
					if err := writeRawEntry(ctx, root, job.path, body, &budget, copyBuf); err != nil {
						fail(fmt.Errorf("recover manifest %q: %w", f.Name, err))
						return false
					}
					eMu.Lock()
					manifestRecoveredNames = append(manifestRecoveredNames, f.Name)
					eMu.Unlock()
					return true
				}
				if skipInvalidAPKResources && f.Flags&1 != 0 {
					// Recover a false encryption flag only when the raw bytes pass
					// the declared size and CRC checks. Genuinely encrypted optional
					// files are omitted with an explicit coverage limitation; DEX
					// files remain fatal because they contain the code under review.
					if body, ok := readFakeEncryptedEntry(f, job.raw); ok {
						if err := writeRawEntry(ctx, root, job.path, body, &budget, copyBuf); err != nil {
							fail(fmt.Errorf("recover %q: %w", f.Name, err))
							return
						}
						fakeEncryptedRecovered.Add(1)
						eMu.Lock()
						fakeEncryptedNames = append(fakeEncryptedNames, f.Name)
						eMu.Unlock()
						if e.isUnknownFile(f.Name) {
							safeTrackUnknown(f.Name)
						}
						continue
					}
					if recoverManifest() {
						continue
					}
					if recoverable {
						skippedEncrypted.Add(1)
					} else if !isAPKDEXEntry(f.Name) {
						skippedOther.Add(1)
						skippedOtherEncrypted.Add(1)
						if isAPKManifestEntry(f.Name) {
							skippedCore.Add(1)
						}
					}
					if recoverable || !isAPKDEXEntry(f.Name) {
						continue
					}
				}
				_, err = extractZipFile(ctx, root, f, job.path, copyBuf, &budget)
				if err != nil {
					if isRecoverableAPKEntryError(err) && recoverManifest() {
						continue
					}
					// Declared compression does not match the bytes (plain
					// data under a Deflate label is the observed repack
					// case): CRC-verified raw recovery before skipping.
					if skipInvalidAPKResources && isRecoverableAPKEntryError(err) {
						if body, ok := recoverMislabelledEntry(f, job.raw); ok {
							if err := writeRawEntry(ctx, root, job.path, body, &budget, copyBuf); err != nil {
								fail(fmt.Errorf("recover %q: %w", f.Name, err))
								return
							}
							mislabelledRecovered.Add(1)
							eMu.Lock()
							mislabelledNames = append(mislabelledNames, f.Name)
							eMu.Unlock()
							if e.isUnknownFile(f.Name) {
								safeTrackUnknown(f.Name)
							}
							continue
						}
					}
					if recoverable && errors.Is(err, zip.ErrChecksum) {
						skippedChecksum.Add(1)
						continue
					}
					if skipInvalidAPKResources && !isAPKDEXEntry(f.Name) && isRecoverableAPKEntryError(err) {
						if recoverable {
							skippedChecksum.Add(1)
						} else {
							skippedOther.Add(1)
							if isAPKManifestEntry(f.Name) {
								skippedCore.Add(1)
							}
						}
						continue
					}
					fail(fmt.Errorf("extract %q: %w", f.Name, err))
					return
				}

				if f.Method == zip.Store {
					ext := strings.ToLower(filepath.Ext(f.Name))
					if ext != "" {
						ext = ext[1:]
						if !noCompressExts[ext] {
							safeTrackNoCompress(ext)
						}
					}
				}

				if e.isUnknownFile(f.Name) {
					safeTrackUnknown(f.Name)
				}
			}
		}()
	}
	wg.Wait()

	if firstErr != nil {
		return firstErr
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if recoveredFake := int(fakeEncryptedRecovered.Load()); recoveredFake > 0 {
		e.addFinding(filepath.Base(zipPath), types.SeverityHigh, fmt.Sprintf(
			"[ARCHIVE_FAKE_ENCRYPTED_ENTRY_RECOVERED] %d ZIP entries marked encrypted in the header were stored unencrypted; CRC-verified contents were recovered and included in the analysis. Entries: %s.",
			recoveredFake, archiveEntryEvidence(fakeEncryptedNames)))
	}
	if recoveredMislabelled := int(mislabelledRecovered.Load()); recoveredMislabelled > 0 {
		e.addFinding(filepath.Base(zipPath), types.SeverityMedium, fmt.Sprintf(
			"[ARCHIVE_ENTRY_RECOVERED] %d ZIP entries failed standard decompression (compression metadata does not match the stored bytes); CRC-verified contents were recovered and included in the analysis. Entries: %s.",
			recoveredMislabelled, archiveEntryEvidence(mislabelledNames)))
	}
	if len(manifestRecoveredNames) > 0 {
		e.addFinding("AndroidManifest.xml", types.SeverityHigh, fmt.Sprintf(
			"[ARCHIVE_MANIFEST_ENTRY_RECOVERED] Recovered structurally validated Android manifest XML despite inconsistent ZIP integrity/compression metadata. ZIP metadata was not trusted; manifest contents remain available to permission and entry-point analysis. Entries: %s.", archiveEntryEvidence(manifestRecoveredNames)))
	}
	encrypted, checksum := int(skippedEncrypted.Load()), int(skippedChecksum.Load())
	otherSkipped := int(skippedOther.Load())
	e.stateMu.Lock()
	e.skippedAPKResources += encrypted + checksum
	e.skippedAPKEntries += encrypted + checksum + otherSkipped
	e.stateMu.Unlock()
	if count := encrypted + checksum; count > 0 {
		// Entries the ZIP header marks encrypted are fully skipped by the
		// extractor — a standard payload-hiding technique (tools that refuse
		// encrypted entries never see the bytes). A checksum-only skip is
		// ordinary corruption and stays informational; an encrypted-flag skip
		// escalates so the finding leaves the zero-weight INFO tier.
		severity := types.SeverityInfo
		reason := fmt.Sprintf(
			"[ARCHIVE_RESOURCE_ENTRIES_SKIPPED] Omitted %d APK resource entries during extraction (%d marked as encrypted, %d failed ZIP checksum validation).",
			count, encrypted, checksum)
		if encrypted > 0 {
			severity = types.SeverityMedium
			reason += " Entries marked encrypted in the ZIP header are a common payload-hiding technique and were not analyzed."
		}
		e.addFinding(filepath.Base(zipPath), severity, reason)
	}
	if otherSkipped > 0 {
		severity := types.SeverityMedium
		if skippedCore.Load() > 0 {
			severity = types.SeverityHigh
		}
		manifestDetail := ""
		if skippedCore.Load() > 0 {
			manifestDetail = " AndroidManifest.xml was unavailable because its archive entry failed integrity/decoding checks; manifest permissions and entry points could not be analyzed."
		}
		e.addFinding(filepath.Base(zipPath), severity, fmt.Sprintf(
			"[ARCHIVE_NONRESOURCE_ENTRIES_SKIPPED] Omitted %d non-resource APK entries (%d marked as encrypted, %d other integrity/decoding failures). The remaining readable files were analyzed; archive coverage is incomplete.%s",
			otherSkipped, skippedOtherEncrypted.Load(), otherSkipped-int(skippedOtherEncrypted.Load()), manifestDetail))
	}
	return nil
}

func isAPKResourceEntry(name string) bool {
	name = normalizeZipEntryName(name)
	return strings.HasPrefix(name, "res/") || strings.HasPrefix(name, "resources.arsc/")
}

func isAPKManifestEntry(name string) bool {
	return normalizeZipEntryName(name) == "AndroidManifest.xml"
}

func isAPKDEXEntry(name string) bool {
	name = strings.ToLower(normalizeZipEntryName(name))
	if pathpkg.Base(name) != name || !strings.HasPrefix(name, "classes") || !strings.HasSuffix(name, ".dex") {
		return false
	}
	index := strings.TrimSuffix(strings.TrimPrefix(name, "classes"), ".dex")
	if index == "" {
		return true
	}
	for _, r := range index {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isRecoverableAPKEntryError(err error) bool {
	if err == nil || errors.Is(err, errZipBomb) {
		return false
	}
	var corrupt flate.CorruptInputError
	if errors.As(err, &corrupt) {
		return true
	}
	return errors.Is(err, zip.ErrAlgorithm) || errors.Is(err, zip.ErrChecksum) ||
		errors.Is(err, zip.ErrFormat) || errors.Is(err, io.ErrUnexpectedEOF)
}

// readFakeEncryptedEntry recovers entries whose ZIP header claims encryption
// but whose stored bytes are plain — a payload-hiding trick that hides the
// entry from every password-gated parser while Android still installs it.
func readFakeEncryptedEntry(f *zip.File, raw io.ReaderAt) ([]byte, bool) {
	if raw == nil || f.Flags&1 == 0 {
		return nil, false
	}
	return recoverMislabelledEntry(f, raw)
}

// recoverMislabelledEntry recovers an entry whose declared compression does
// not match its bytes: plain stored data under a Deflate header (observed
// in repacked bundle zips, where standard readers die with flate corrupt
// input), deflate data behind a false encryption flag, or a ZipCrypto
// 12-byte header prefix over either. Every candidate must reproduce the
// declared uncompressed size and CRC32 exactly, so a wrong guess can
// never substitute content. Bounded to entries that fit comfortably in
// memory; larger damaged entries fall through to the skip accounting.
func recoverMislabelledEntry(f *zip.File, raw io.ReaderAt) ([]byte, bool) {
	if raw == nil {
		return nil, false
	}
	if isAPKManifestEntry(f.Name) && f.UncompressedSize64 > maxXMLBytes {
		return nil, false
	}
	// In-memory recovery bound: the common damaged cases are nested APKs
	// and resources, not multi-hundred-MB members.
	if f.CompressedSize64 == 0 || f.CompressedSize64 > 64<<20 || f.UncompressedSize64 > 128<<20 {
		return nil, false
	}
	off, err := f.DataOffset()
	if err != nil {
		return nil, false
	}
	comp := make([]byte, f.CompressedSize64)
	if _, err := raw.ReadAt(comp, off); err != nil {
		return nil, false
	}
	try := func(body []byte) bool {
		return int64(len(body)) == int64(f.UncompressedSize64) && crc32CheckSum(body) == f.CRC32
	}
	// Plain stored bytes (also covers a Store entry, and a nominally
	// Deflate entry whose payload was never compressed).
	if try(comp) {
		return comp, true
	}
	encrypted := f.Flags&1 != 0
	if encrypted && len(comp) > 12 && try(comp[12:]) {
		return comp[12:], true
	}
	candidates := [][]byte{comp}
	if encrypted && len(comp) > 12 {
		candidates = append(candidates, comp[12:])
	}
	for _, cand := range candidates {
		fr := flate.NewReader(bytes.NewReader(cand))
		body, readErr := io.ReadAll(io.LimitReader(fr, int64(f.UncompressedSize64)+1))
		fr.Close()
		if readErr == nil && try(body) {
			return body, true
		}
	}
	return nil, false
}

func crc32CheckSum(body []byte) uint32 {
	return crc32.ChecksumIEEE(body)
}

// writeRawEntry persists a fake-encrypted entry's recovered body using the
// same temp-file + rename flow as extractZipFile.
func writeRawEntry(ctx context.Context, root *os.Root, outPath string, body []byte, budget *atomic.Int64, buf []byte) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	tmpPath := filepath.Join(filepath.Dir(outPath), ".apkloader-"+rand.Text())
	out, err := root.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	keepTemp := false
	defer func() {
		if !keepTemp {
			_ = root.Remove(tmpPath)
		}
	}()
	written, copyErr := io.CopyBuffer(extractionBudgetWriter{w: out, remaining: budget}, bytes.NewReader(body), buf)
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		budget.Add(written)
		return fmt.Errorf("write fake-encrypted body: %w", cmp.Or(copyErr, closeErr))
	}
	if err := root.Rename(tmpPath, outPath); err != nil {
		if _, statErr := root.Lstat(outPath); statErr != nil {
			budget.Add(written)
			return err
		}
		if removeErr := root.Remove(outPath); removeErr != nil && !os.IsNotExist(removeErr) {
			budget.Add(written)
			return removeErr
		}
		if err := root.Rename(tmpPath, outPath); err != nil {
			budget.Add(written)
			return err
		}
	}
	keepTemp = true
	return nil
}

type zipExtractJob struct {
	file  *zip.File
	path  string
	isDir bool
	// raw reads the archive's own bytes for fake-encrypted entries whose
	// payload is stored unencrypted (the flag bit is a hiding trick that
	// standard parsers honor and Android ignores).
	raw io.ReaderAt
}

// planZipExtraction validates central-directory metadata before any file is
// written and resolves every entry to an unambiguous destination path.
func (e *Extractor) planZipExtraction(files []*zip.File, destDir string, allowPartialAPK bool) ([]zipExtractJob, error) {
	var longNames []string
	longCount, longestName := 0, 0
	for _, file := range files {
		if len(file.Name) > 256 {
			longCount++
			longestName = max(longestName, len(file.Name))
			if len(longNames) < 3 {
				longNames = append(longNames, file.Name)
			}
		}
	}
	e.recordLongArchiveNames(longNames, longCount, longestName)
	// Remove parser decoys before normalization, directory planning, integrity
	// checks and artifact scanning. Renaming them to *_dup still let Hermes,
	// DEX and ELF parsers consume the planted content.
	filtered := make([]*zip.File, 0, len(files))
	var decoys []string
	decoyCount := 0
	for _, f := range files {
		if target := apkzip.DecoyTarget(f.Name); target != "" && !f.FileInfo().IsDir() {
			decoyCount++
			if len(decoys) < 64 {
				decoys = append(decoys, fmt.Sprintf("%q -> %q (decoy_zip_entry)", archiveEvidencePath(f.Name), target))
			}
			continue
		}
		filtered = append(filtered, f)
	}
	if decoyCount > 0 {
		sort.Strings(decoys)
		e.addFinding("APK central directory", types.SeverityHigh, fmt.Sprintf(
			"[ZIP_SHADOWED_CRITICAL_ENTRIES] Excluded %d noncanonical critical ZIP entries before parsing. Exact canonical entries are analyzed independently. Entries (up to 64): %s", decoyCount, strings.Join(decoys, "; ")))
	}
	files = filtered
	// Packers plant decoy primary files at rooted names ("/AndroidManifest.xml",
	// "//classes.dex") AHEAD of the real entry, so naive path normalization
	// hands the canonical name to the decoy and the OS-visible file ends up
	// renamed to _dupN — the scanner then silently analyzes the decoy
	// manifest (observed: 11 permissions missing, 60509→42742 bytes). Exact
	// original names always win normalized collisions: within each
	// normalized-name group, canonical entries sort first and rooted
	// duplicates are disambiguated instead.
	sortedFiles := make([]*zip.File, len(files))
	copy(sortedFiles, files)
	sort.SliceStable(sortedFiles, func(i, j int) bool {
		ni, nj := normalizeZipEntryName(sortedFiles[i].Name), normalizeZipEntryName(sortedFiles[j].Name)
		if ni != nj {
			return ni < nj
		}
		return isExactZipEntryName(sortedFiles[i].Name) && !isExactZipEntryName(sortedFiles[j].Name)
	})
	files = sortedFiles

	jobs := make([]zipExtractJob, 0, len(files))
	seen := make(map[string]zipExtractJob, len(files))
	var declaredTotal uint64
	var relocatedLongPaths []string

	pathKey := func(p string) string {
		p = filepath.Clean(p)
		if runtime.GOOS == "windows" {
			p = strings.ToLower(p)
		}
		return p
	}
	rootKey := pathKey(destDir)
	originalJobs := make([]zipExtractJob, 0, len(files))
	occupied := make(map[string]bool, len(files))
	for _, f := range files {
		normalName := normalizeZipEntryName(f.Name)
		outPath, ok := plannedZipOutputPath(destDir, normalName)
		if ok && (f.Mode().IsRegular() || f.Mode().IsDir()) {
			originalJobs = append(originalJobs, zipExtractJob{file: f, path: outPath, isDir: f.Mode().IsDir()})
			occupied[pathKey(outPath)] = true
		}
	}
	// Use native paths consistently in both the directory pre-pass and the
	// file collision lookup. Mixing slash and backslash keys missed every
	// file/directory collision on Windows.
	requiredDirectories := func(jobs []zipExtractJob) map[string]bool {
		dirs := make(map[string]bool)
		for _, job := range jobs {
			p := job.path
			if !job.isDir {
				p = filepath.Dir(p)
			}
			for pathKey(p) != rootKey && filepath.Dir(p) != p {
				dirs[pathKey(p)] = true
				p = filepath.Dir(p)
			}
		}
		return dirs
	}
	neededDirs := requiredDirectories(originalJobs)

	// Protected APKs place resources below names that are also primary files,
	// such as AndroidManifest.xml/anim/x.xml. Keep the manifest, DEX and ARSC
	// at their expected names and relocate only those resource directories.
	directoryAliases := make(map[string]string)
	for _, job := range originalJobs {
		key := pathKey(job.path)
		rel, err := filepath.Rel(destDir, job.path)
		if err != nil || job.isDir || !neededDirs[key] || !isPrimaryAPKRootFile(rel) {
			continue
		}
		if _, exists := directoryAliases[key]; exists {
			continue
		}
		for counter := 1; counter <= 1000; counter++ {
			candidate := fmt.Sprintf("%s_resources%d", job.path, counter)
			candidateKey := pathKey(candidate)
			if !occupied[candidateKey] && !neededDirs[candidateKey] {
				directoryAliases[key] = candidate
				occupied[candidateKey] = true
				e.warn("relocated ZIP resource directory: %q -> %q", rel, filepath.Base(candidate))
				break
			}
		}
		if _, found := directoryAliases[key]; !found {
			return nil, fmt.Errorf("%w: cannot relocate directory for %q", errZipPathConflict, job.file.Name)
		}
	}
	projectPath := func(outPath string, isDir bool) string {
		rel, err := filepath.Rel(destDir, outPath)
		if err != nil {
			return outPath
		}
		parts := strings.SplitN(rel, string(os.PathSeparator), 2)
		alias, exists := directoryAliases[pathKey(filepath.Join(destDir, parts[0]))]
		if exists && (isDir || len(parts) == 2) {
			if len(parts) == 1 {
				return alias
			}
			return filepath.Join(alias, parts[1])
		}
		return outPath
	}
	for i := range originalJobs {
		originalJobs[i].path = projectPath(originalJobs[i].path, originalJobs[i].isDir)
	}
	neededDirs = requiredDirectories(originalJobs)

	for _, f := range files {
		normalName := normalizeZipEntryName(f.Name)
		outPath, ok := plannedZipOutputPath(destDir, normalName)
		if !ok {
			// Length limits are a host extraction restriction, not evidence
			// that an archive member escapes the extraction root. Validate
			// containment separately so long traversal names still alert.
			if _, contained := safeZipOutputPathUnbounded(destDir, normalName); contained && zipEntryPathTooLong(normalName) {
				// plannedZipOutputPath normally relocates safe overlong names;
				// retain this guard for an unexpected shortening failure.
				continue
			}
			if normalName == "" {
				// A name that is empty after normalization (e.g. a bare "\"
				// entry) carries no path at all: skip it as junk without
				// accusing the archive of traversal.
				e.warn("skip empty ZIP entry name: %q", f.Name)
				continue
			}
			e.warn("skip unsafe ZIP path: %q", f.Name)
			e.addFinding(f.Name, types.SeverityCritical, "[ARCHIVE_PATH_TRAVERSAL] Unsafe archive entry path was blocked (CWE-22)")
			continue
		}

		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			e.warn("skip ZIP symlink: %q", f.Name)
			e.addFinding(f.Name, types.SeverityHigh, "[ARCHIVE_SYMLINK] Archive symlink was blocked")
			continue
		}
		if !mode.IsRegular() && !mode.IsDir() {
			e.warn("skip unsupported ZIP entry: %q", f.Name)
			continue
		}

		isDir := mode.IsDir()
		if !isDir {
			if f.Method != zip.Store && f.Method != zip.Deflate &&
				(!allowPartialAPK || isAPKDEXEntry(f.Name)) {
				return nil, fmt.Errorf("%w: method %d in %q", zip.ErrAlgorithm, f.Method, f.Name)
			}
			// For analysis-only manifest recovery, both ZIP size fields may be
			// decoys. Its actual bytes are still limited by maxXMLBytes below;
			// keep strict metadata limits for code and every other member.
			if !(allowPartialAPK && isAPKManifestEntry(f.Name)) {
				if f.UncompressedSize64 > uint64(zipEntryLimit(f.Name)) {
					return nil, fmt.Errorf("%w: %q is %d bytes", errZipBomb, f.Name, f.UncompressedSize64)
				}
				if f.UncompressedSize64 > uint64(maxExtractSize)-declaredTotal {
					return nil, errZipBomb
				}
				declaredTotal += f.UncompressedSize64

				if f.CompressedSize64 > 0 {
					ratio := float64(f.UncompressedSize64) / float64(f.CompressedSize64)
					if ratio > maxZipRatio {
						return nil, fmt.Errorf("%w: %.0fx ratio in %q", errZipBomb, ratio, f.Name)
					}
					// Deflate never shrinks incompressible input, and a large
					// entry it could not shrink is encrypted or already
					// compressed: the central directory alone shows it, before
					// any byte is read. Tiny entries are excluded because the
					// Deflate header and trailer alone exceed their payload.
					if f.Method == zip.Deflate && f.UncompressedSize64 >= incompressibleEntryMinBytes && f.CompressedSize64 >= f.UncompressedSize64 {
						e.addFinding(f.Name, types.SeverityLow, fmt.Sprintf(
							"[ARCHIVE_INCOMPRESSIBLE_ENTRY] Deflate stored %q larger than its input (%d compressed vs %d uncompressed bytes). Code, text and resources compress; an incompressible entry of this size is encrypted or already-compressed content and, combined with high entropy, indicates an embedded payload.",
							f.Name, f.CompressedSize64, f.UncompressedSize64))
					}
				}
			}
		}

		outPath = projectPath(outPath, isDir)
		key := pathKey(outPath)
		needsRename := neededDirs[key] && !isDir
		if previous, exists := seen[key]; exists {
			if previous.isDir && isDir {
				continue
			}
			if !isDir {
				needsRename = true
			} else if !previous.isDir {
				// A directory colliding with an already-planned file: the
				// file planner above already renamed the file (its path was
				// in neededDirs), so this only triggers when the pre-pass
				// missed it вЂ” skip the dir rather than failing MkdirAll.
				e.warn("skip ZIP directory colliding with file: %q", f.Name)
				continue
			}
		}
		if needsRename {
			// On Windows/case-insensitive filesystems, obfuscated APKs often contain entries
			// differing only in case (e.g. res/Fo.png vs res/fo.png). Disambiguate path instead of erroring out.
			ext := filepath.Ext(outPath)
			base := strings.TrimSuffix(outPath, ext)
			for counter := 1; counter <= 1000; counter++ {
				newPath := fmt.Sprintf("%s_dup%d%s", base, counter, ext)
				newKey := pathKey(newPath)
				if _, dupExists := seen[newKey]; !dupExists && !neededDirs[newKey] {
					e.warn("disambiguated ZIP path collision: %q -> %q", f.Name, filepath.Base(newPath))
					// A rooted duplicate of a primary APK file losing its
					// collision is a planted decoy, not a packer accident:
					// make the anti-analysis behavior visible in the report.
					if !isExactZipEntryName(f.Name) && isPrimaryAPKRootFile(normalizeZipEntryName(f.Name)) {
						e.warn("packer decoy %q renamed; exact-name entry kept", f.Name)
					}
					outPath = newPath
					key = newKey
					break
				}
			}
		}
		job := zipExtractJob{file: f, path: outPath, isDir: isDir}
		seen[key] = job
		jobs = append(jobs, job)
		if !isDir && zipEntryPathTooLong(normalName) {
			rel, _ := filepath.Rel(destDir, outPath)
			relocatedLongPaths = append(relocatedLongPaths, archiveEvidencePath(f.Name)+" -> "+filepath.ToSlash(rel))
		}
	}

	if len(relocatedLongPaths) > 0 {
		e.addFindings([]types.ArtifactFinding{{
			Path: "APK central directory", Title: "Archive paths safely relocated", Severity: types.SeverityInfo,
			Reason:      fmt.Sprintf("[ARCHIVE_PATH_LIMIT_ENTRIES_RELOCATED] Relocated %d safe archive files whose names exceed host extraction path limits; their contents remain included in analysis.", len(relocatedLongPaths)),
			Payload:     boundedArchiveNameEvidence(relocatedLongPaths),
			PayloadFull: strings.Join(relocatedLongPaths, "\n"),
		}})
	}
	return jobs, nil
}

func isPrimaryAPKRootFile(name string) bool {
	if strings.ContainsAny(name, "/\\") {
		return false
	}
	name = strings.ToLower(name)
	if name == "androidmanifest.xml" || name == "resources.arsc" {
		return true
	}
	if !strings.HasPrefix(name, "classes") || !strings.HasSuffix(name, ".dex") {
		return false
	}
	index := strings.TrimSuffix(strings.TrimPrefix(name, "classes"), ".dex")
	for _, digit := range index {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

// normalizeZipEntryName canonicalizes a ZIP entry name the way Info-ZIP and
// Python's zipfile do: backslashes become slashes, a leading slash is treated
// as root-relative and repeated slashes collapse. Packers and repack tools
// routinely emit duplicate entries such as "/AndroidManifest.xml",
// "//classes.dex" or a bare backslash alongside the plain root files; those
// are rooted duplicates, not traversal attempts, so validation must run on the
// normalized name instead of reporting a CWE-22 attack for every copy.
func normalizeZipEntryName(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = strings.TrimLeft(name, "/")
	for strings.Contains(name, "//") {
		name = strings.ReplaceAll(name, "//", "/")
	}
	return name
}

// isExactZipEntryName reports whether an entry's original name is already
// canonical — what Android's package installer reads. Rooted duplicates
// ("/x", "//x", "a\\b", "a//b") are decoys by construction.
func isExactZipEntryName(name string) bool {
	return name == normalizeZipEntryName(name)
}

func safeZipOutputPath(destDir, name string) (string, bool) {
	name = normalizeZipEntryName(name)
	if zipEntryPathTooLong(name) {
		return "", false
	}
	return safeZipOutputPathUnbounded(destDir, name)
}

// plannedZipOutputPath keeps safe overlong members in the analysis set by
// moving them under a deterministic short name. Windows rejects paths close
// to MAX_PATH even though the ZIP member itself is contained and harmless;
// silently dropping those members creates a coverage blind spot. The digest
// preserves a one-to-one mapping between distinct original names while the
// basename remains useful in the extracted tree and report.
func plannedZipOutputPath(destDir, name string) (string, bool) {
	name = normalizeZipEntryName(name)
	if out, ok := safeZipOutputPath(destDir, name); ok {
		return out, true
	}
	if !zipEntryPathTooLong(name) {
		return "", false
	}
	if _, contained := safeZipOutputPathUnbounded(destDir, name); !contained {
		return "", false
	}
	sum := sha256.Sum256([]byte(name))
	base := pathpkg.Base(name)
	if base == "." || base == "/" || base == "" {
		base = "entry"
	}
	base = sanitizeWindowsSegment(base)
	if base == "" {
		base = "entry"
	}
	if len(base) > 80 {
		base = base[:80]
	}
	shortName := "__mega_longpath__" + string(filepath.Separator) + hex.EncodeToString(sum[:12]) + "_" + base
	return safeZipOutputPathUnbounded(destDir, shortName)
}

func zipEntryPathTooLong(name string) bool {
	// Anti-analysis archives ship entries whose names approach the zip-format
	// maximum (65535 bytes); the OS layer then fails the write and aborts the
	// whole extraction. Windows caps each path component at 255 UTF-16 units
	// and the whole path at 260 without the \\?\ prefix — reject overlong
	// names up front so they are skipped like other decoys.
	if len(name) > 240 {
		return true
	}
	for _, part := range strings.Split(name, "/") {
		if len(part) > 120 {
			return true
		}
	}
	return false
}

// safeZipOutputPathUnbounded checks path safety independently of host limits.
// Callers must still enforce zipEntryPathTooLong before writing a member.
func safeZipOutputPathUnbounded(destDir, name string) (string, bool) {
	name = normalizeZipEntryName(name)
	if name == "" || strings.IndexByte(name, 0) >= 0 {
		return "", false
	}
	// Reject every parent component, including a/../b that would otherwise
	// normalize back inside the root, and Windows alternate data streams.
	for _, part := range strings.Split(name, "/") {
		if part == ".." || strings.Contains(part, ":") {
			return "", false
		}
		if runtime.GOOS == "windows" && part != "" && part != "." && (strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ")) {
			return "", false
		}
	}

	cleanName := pathpkg.Clean(name)
	if cleanName == "." || cleanName == ".." || strings.HasPrefix(cleanName, "../") {
		return "", false
	}
	// Reject Windows drive-qualified paths even when running on Unix so an
	// archive cannot become unsafe when moved between platforms.
	if len(cleanName) >= 2 && cleanName[1] == ':' {
		return "", false
	}

	relPath := filepath.FromSlash(cleanName)
	if filepath.IsAbs(relPath) || filepath.VolumeName(relPath) != "" {
		return "", false
	}
	relPath = sanitizeWindowsPath(relPath)
	outPath := filepath.Join(destDir, relPath)
	rel, err := filepath.Rel(destDir, outPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", false
	}
	return outPath, true
}

type extractionBudgetWriter struct {
	w         io.Writer
	remaining *atomic.Int64
}

func (w extractionBudgetWriter) Write(p []byte) (int, error) {
	need := int64(len(p))
	for {
		remaining := w.remaining.Load()
		if need > remaining {
			return 0, errZipBomb
		}
		if w.remaining.CompareAndSwap(remaining, remaining-need) {
			break
		}
	}

	n, err := w.w.Write(p)
	if n < len(p) {
		w.remaining.Add(int64(len(p) - n))
	}
	return n, err
}

// extractZipFile writes through a shared extraction budget and only replaces
// the destination after the entry has passed decompression and CRC checks.
func extractZipFile(ctx context.Context, root *os.Root, f *zip.File, outPath string, buf []byte, budget *atomic.Int64) (uint64, error) {
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()

	// Try direct write first (common case: fresh extraction).
	out, err := root.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	useTempPath := false
	var tmpPath string
	if err != nil {
		// Destination exists or parent missing; fall back to temp + rename.
		useTempPath = true
		tmpPath = filepath.Join(filepath.Dir(outPath), ".apkloader-"+rand.Text())
		out, err = root.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return 0, err
		}
	}
	keepTemp := false
	defer func() {
		if useTempPath && !keepTemp {
			_ = root.Remove(tmpPath)
		}
	}()
	if err := out.Chmod(0644); err != nil {
		_ = out.Close()
		return 0, err
	}

	limit := zipEntryLimit(f.Name)
	limited := io.LimitReader(extractionContextReader{ctx: ctx, reader: rc}, limit+1)
	written, copyErr := io.CopyBuffer(extractionBudgetWriter{w: out, remaining: budget}, limited, buf)
	closeErr := out.Close()

	if copyErr != nil {
		budget.Add(written)
		if !useTempPath {
			_ = root.Remove(outPath)
		}
		return 0, copyErr
	}
	if closeErr != nil {
		budget.Add(written)
		if !useTempPath {
			_ = root.Remove(outPath)
		}
		return 0, closeErr
	}
	if written > limit {
		budget.Add(written)
		if !useTempPath {
			_ = root.Remove(outPath)
		}
		return 0, errZipBomb
	}
	if uint64(written) != f.UncompressedSize64 {
		budget.Add(written)
		if !useTempPath {
			_ = root.Remove(outPath)
		}
		return 0, zip.ErrFormat
	}

	if useTempPath {
		if err := root.Rename(tmpPath, outPath); err != nil {
			// Windows does not replace an existing destination with Rename.
			if _, statErr := root.Lstat(outPath); statErr != nil {
				budget.Add(written)
				return 0, err
			}
			if removeErr := root.Remove(outPath); removeErr != nil && !os.IsNotExist(removeErr) {
				budget.Add(written)
				return 0, removeErr
			}
			if err := root.Rename(tmpPath, outPath); err != nil {
				budget.Add(written)
				return 0, err
			}
		}
		keepTemp = true
	}

	return uint64(written), nil
}

func zipEntryLimit(name string) int64 {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".xml":
		return maxXMLBytes
	case ".svg":
		return 8 << 20
	case ".arsc":
		return maxARSCBytes
	default:
		return int64(maxSingleFile)
	}
}

type extractionContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r extractionContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

// isUnknownFile returns true when a ZIP entry is outside the standard
// APK structure (res/, assets/, smali/, lib/, dex, manifest, META-INF,
// original/, build/, unknown/). Apktool places these in unknown/.
func (e *Extractor) isUnknownFile(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "res/") ||
		strings.HasPrefix(lower, "assets/") ||
		strings.HasPrefix(lower, "smali") ||
		strings.HasPrefix(lower, "lib/") ||
		strings.HasPrefix(lower, "meta-inf/") ||
		strings.HasPrefix(lower, "original/") ||
		strings.HasPrefix(lower, "build/") ||
		strings.HasPrefix(lower, "unknown/") ||
		strings.HasPrefix(lower, "kotlin/") ||
		lower == "androidmanifest.xml" ||
		strings.HasSuffix(lower, ".dex") ||
		lower == "resources.arsc" ||
		lower == "omnisec-meta.json" ||
		lower == "apktool.yml" {
		return false
	}
	return true
}

// saveApkToolMeta writes omnisec-meta.json with doNotCompress, unknownFiles
// and package metadata extracted from the APK.
func (e *Extractor) saveApkToolMeta(destDir string) error {
	meta := &APKMeta{
		Tool:   "Mega-Analyzer",
		Format: "omnisec-v1",
	}
	if e.Meta != nil {
		meta.Package = e.Meta.Package
		meta.VersionCode = e.Meta.VersionCode
		meta.VersionName = e.Meta.VersionName
		meta.MinSDK = e.Meta.MinSDK
		meta.TargetSDK = e.Meta.TargetSDK
	}
	for ext := range e.DoNotCompress {
		meta.DoNotCompress = append(meta.DoNotCompress, ext)
	}
	sort.Strings(meta.DoNotCompress)
	meta.UnknownFiles = append([]string(nil), e.UnknownFiles...)
	sort.Strings(meta.UnknownFiles)

	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(destDir, "omnisec-meta.json"), data, 0644)
}

// analyzeArtifacts walks the directory tree and runs heuristic scans
// on cache and patch files. Results go into e.Findings.
// All findings are indicators вЂ” binary files produce false positives.
// Manual triage is required before treating any finding as a verdict.
func (e *Extractor) analyzeArtifacts(root string) {
	auditCount := 0

	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			e.warn("artifact walk error at %s: %v", path, err)
			return nil
		}
		if d.IsDir() {
			return nil
		}

		auditCount++
		if auditCount > maxAuditFiles {
			e.warn("artifact scan limit (%d files) reached вЂ” stopping early", maxAuditFiles)
			return filepath.SkipAll
		}

		lname := strings.ToLower(d.Name())

		isCacheArtifact := isCachePath(path) || isCacheExtension(lname)
		isPatch := strings.HasSuffix(lname, ".patch") || strings.HasSuffix(lname, ".diff")
		isOBB := strings.HasSuffix(lname, ".obb") || strings.HasSuffix(lname, ".unity3d") || strings.HasSuffix(lname, ".assetbundle")
		isJAR := isJavaArchiveName(lname)
		// Machine code must always reach the native scanner below: an .exe
		// (or .dll/.so/.elf) sitting in a plain zip otherwise walks past
		// with zero findings вЂ” exactly how a 34 MB dropper stub scored 0.
		isNative := isLikelyMachineCode(lname)

		if !isCacheArtifact && !isPatch && !isOBB && !isJAR && !isNative {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			e.warn("stat %s: %v", path, err)
			return nil
		}

		rel := strings.TrimPrefix(path, root)

		if isCacheArtifact && info.Size() > 50*1024*1024 {
			e.addFinding(path, types.SeverityMedium,
				fmt.Sprintf("cache artifact size anomaly: %d MB вЂ” possible embedded payload",
					info.Size()/1024/1024),
			)
		}

		if isJAR {
			e.analyzeJavaArchive(path)
		}

		if isOBB {
			res, err := obb.Scan(path)
			if err == nil && res != nil {
				e.warn("[obb] %s в†’ engine=%s bundles=%d payloads=%d urls=%d trackers=%d",
					rel, res.Engine, len(res.AssetBundles), len(res.HiddenPayloads),
					len(res.SuspiciousURLs), len(res.TrackerHints))
				for _, p := range res.HiddenPayloads {
					sev := types.SeverityMedium
					if p.Severity == "high" {
						sev = types.SeverityHigh
					}
					e.addFinding(path, sev, fmt.Sprintf("OBB hidden payload: %s (%s) вЂ” %s",
						p.Type, p.Path, p.Description))
				}
				for _, u := range res.SuspiciousURLs {
					e.addFinding(path, types.SeverityMedium,
						fmt.Sprintf("OBB URL: %s", u))
				}
				for _, t := range res.TrackerHints {
					e.addFinding(path, types.SeverityMedium,
						fmt.Sprintf("OBB tracker: %s", t))
				}
			}
			return nil
		}

		if isLikelyMachineCode(path) {
			e.addNativeSoPath(path)
			e.analyzeNativeSo(path)
		}

		hits := e.scanHeuristics(path, info.Size())
		for _, h := range hits {
			severity := types.SeverityMedium
			if isPatch {
				severity = types.SeverityHigh
			}
			e.addFinding(path, severity, h)
		}

		if len(hits) == 0 {
			e.warn("[artifact] %s (%.1f KB) вЂ” no suspicious patterns found",
				rel, float64(info.Size())/1024)
		}

		return nil
	})

	if err != nil {
		e.warn("analyzeArtifacts: walk error: %v", err)
	}
}

// scanHeuristics reads up to heuristicScanLimit bytes and searches for
// suspicious byte patterns. Returns human-readable reasons for each hit.
// Binary files will produce false positives вЂ” results are indicators only.
func (e *Extractor) scanHeuristics(path string, fileSize int64) []string {
	f, err := os.Open(path)
	if err != nil {
		e.warn("scanHeuristics open %s: %v", path, err)
		return nil
	}
	defer f.Close()

	// Clamp limit to actual file size to avoid over-allocation.
	limit := int64(heuristicScanLimit)
	if fileSize < limit {
		limit = fileSize
	}

	// Cast int64 в†’ int for make() вЂ” safe here because limit в‰¤ heuristicScanLimit = 4 MB.
	buf := make([]byte, int(limit))
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.ErrUnexpectedEOF {
		e.warn("scanHeuristics read %s: %v", path, err)
		return nil
	}
	data := buf[:n]

	// The native parser already emits these byte references with a stable rule
	// ID and boundary-aware evidence. Keep other artifact heuristics, including
	// on unrecognized files or when the native scanner did not produce the hit.
	nativeReferences := map[string]bool{}
	e.stateMu.Lock()
	for marker := range e.nativeStringReferences[path] {
		nativeReferences[marker] = true
	}
	e.stateMu.Unlock()
	var hits []string
	for _, pattern := range suspiciousPatterns {
		if bytes.Contains(data, pattern) && !nativeReferences[string(pattern)] {
			hits = append(hits, fmt.Sprintf("pattern match: %q", pattern))
		}
	}

	// Structural heuristic: DEX magic inside a cache artifact that also
	// contains an exec() call is a strong code-injection indicator.
	// Still SUSPECT вЂ” not a verdict.
	if bytes.Contains(data, magicDEX) && bytes.Contains(data, []byte("exec(")) {
		hits = append(hits, "embedded DEX with exec() call вЂ” high-confidence injection indicator")
	}

	return hits
}

func isJavaArchiveName(path string) bool {
	lname := strings.ToLower(path)
	return strings.HasSuffix(lname, ".jar") || strings.HasSuffix(lname, ".war") || strings.HasSuffix(lname, ".ear") || strings.HasSuffix(lname, ".aar")
}

func (e *Extractor) analyzeJavaArchive(path string) {
	rep, err := jarloader.Analyze(path)
	if err != nil {
		e.warn("jar analysis failed for %s: %v", path, err)
		return
	}
	if !rep.Complete {
		e.warn("JAR inspection incomplete for %s: %d unreadable classes, %d recorded issues; %s", path, rep.UnparseableClasses, len(rep.InspectionIssues), rep.TruncateReason)
		for i, issue := range rep.InspectionIssues {
			if i >= 20 {
				break
			}
			e.warn("JAR inspection gap %s!/%s: %s", path, issue.Entry, issue.Reason)
		}
	}
	for _, f := range rep.Findings {
		reason := fmt.Sprintf("JAR finding: %s (%s)", f.Pattern, f.ReasonForSeverity)
		if f.Context != "" {
			reason += " вЂ” " + types.TruncateString(f.Context, 120)
		}
		evidence := f
		e.addFindings([]types.ArtifactFinding{{Path: path, Severity: f.Severity, Reason: reason, JVMEvidence: &evidence}})
		e.warn("[%s] %s вЂ” %s", f.Severity, filepath.Base(path), reason)
	}
	// Surface JAR crack points into the unified aggregation and as a compact
	// artifact finding so they show even if result.CrackPoint is never built.
	for _, cp := range rep.CrackPoints {
		e.addCrackPoint(cp)
		e.addFinding(path, crackPointSeverity(cp.Confidence),
			fmt.Sprintf("Crack point [%s]: %s (confidence %.2f) вЂ” %s",
				cp.Category, cp.Method, cp.Confidence, cp.Suggestion))
	}
	for _, dep := range rep.VulnDeps {
		sev := types.SeverityMedium
		switch strings.ToLower(dep.Severity) {
		case "critical":
			sev = types.SeverityCritical
		case "high":
			sev = types.SeverityHigh
		case "info":
			sev = types.SeverityInfo
		case "low":
			sev = types.SeverityLow
		}
		e.addFinding(path, sev, fmt.Sprintf("JAR vulnerable dependency: %s %s вЂ” %s", dep.Library, dep.CVE, dep.Summary))
	}
	// Surface declared mod-loader metadata as inventory: without this the
	// report shows JAR findings but never says WHAT mod the archive is.
	for _, mod := range rep.Mods {
		e.addFinding(path, types.SeverityInfo, describeJavaMod(mod))
	}
}

// describeJavaMod renders one mod-loader descriptor as a single inventory
// line (id, name, version, loader, game versions, authors, dep count) so the
// CLI report names the mod instead of only listing its bytecode findings.
func describeJavaMod(mod jarloader.JavaMod) string {
	var b strings.Builder
	id := mod.ID
	if id == "" {
		id = "unknown-id"
	}
	fmt.Fprintf(&b, "JAR mod metadata: %s", id)
	if mod.Name != "" && mod.Name != id {
		fmt.Fprintf(&b, " %q", mod.Name)
	}
	if mod.Version != "" {
		fmt.Fprintf(&b, " v%s", mod.Version)
	}
	if mod.Loader != "" {
		fmt.Fprintf(&b, " [%s]", mod.Loader)
	}
	if mod.GameVersion != "" {
		fmt.Fprintf(&b, " mc %s", mod.GameVersion)
	}
	authors := mod.Authors
	extra := ""
	if len(authors) > 3 {
		extra = fmt.Sprintf(" +%d more", len(authors)-3)
		authors = authors[:3]
	}
	if len(authors) > 0 {
		fmt.Fprintf(&b, " by %s%s", strings.Join(authors, ", "), extra)
	}
	if n := len(mod.Dependencies); n > 0 {
		word := "deps"
		if n == 1 {
			word = "dep"
		}
		fmt.Fprintf(&b, " вЂ” %d declared %s", n, word)
	}
	return b.String()
}

// maxNativeScanBytes caps a single machine-code input handed to the native
// (Rust/Go) scanners. ZIP entries up to 3 GB can claim a .so/.dll/.exe name;
// buffering one fully (twice, for base+Aetrium) used to be an easy OOM.
// 64 MiB covers all real-world .so files вЂ” anything larger is a red flag anyway.
const maxNativeScanBytes = 64 << 20

// maxCachedNativeFiles bounds the nativeData map: each entry can hold up to
// maxNativeScanBytes, so an APK with dozens of .so files must not pin them
// all. Files beyond the cap are re-read (capped) by the weaponization pass;
// the OS page cache makes that cheap.
const maxCachedNativeFiles = 8

// readNativeFile reads path, refusing to buffer anything above
// maxNativeScanBytes.
func readNativeFile(path string) ([]byte, error) {
	if info, err := os.Stat(path); err == nil && info.Size() > maxNativeScanBytes {
		return nil, fmt.Errorf("native file too large to scan: %d bytes (limit %d)", info.Size(), maxNativeScanBytes)
	}
	return os.ReadFile(path)
}

// isEngineLibraryAntiDebugString reports anti-debug native string hits in
// stock Unity engine libraries, where crash-handler /proc and ptrace
// strings are routine runtime inventory.
func isEngineLibraryAntiDebugString(f NativeFinding, path string) bool {
	if f.Category != "anti-debug" {
		return false
	}
	base := strings.ToLower(path[strings.LastIndexAny(path, "/\\")+1:])
	return base == "libunity.so" || base == "libil2cpp.so"
}

// isAPKNativeLibraryPath reports lib/<abi>/*.so shaped paths inside an APK
// (the walk path may be absolute or extraction-root-relative).
func isAPKNativeLibraryPath(p string) bool {
	parts := strings.Split(strings.ReplaceAll(p, "\\", "/"), "/")
	if !strings.HasSuffix(strings.ToLower(parts[len(parts)-1]), ".so") {
		return false
	}
	for i, part := range parts {
		if part == "lib" && len(parts)-i >= 3 {
			return true
		}
	}
	return false
}

func (e *Extractor) analyzeNativeSo(path string) {
	data, err := readNativeFile(path)
	if err != nil {
		e.warn("failed to read .so file %s: %v", path, err)
		return
	}
	// .bin is a common resource extension (kotlinx ships DebugProbesKt.bin).
	// JVM classes share 0xCAFEBABE with Mach-O fat binaries, so hand them to
	// the JVM artifact path instead of the machine-code parsers.
	if isJavaClassFile(data) {
		e.warn("[native] %s is a JVM class file, not machine code — skipped", path)
		return
	}
	// Remember the bytes so the Aetrium weaponization pass reuses them
	// instead of reading (and scanning) the same file a second time.
	// The entry count is capped вЂ” see maxCachedNativeFiles вЂ” and
	// runWeaponization frees entries progressively, so a many-.so APK
	// cannot pin hundreds of MiB for the whole run.
	e.stateMu.Lock()
	if e.nativeData == nil {
		e.nativeData = make(map[string][]byte, 8)
	}
	if len(e.nativeData) < maxCachedNativeFiles {
		e.nativeData[path] = data
	}
	e.stateMu.Unlock()

	// We only do the BASE scan here.
	// ML-Aetrium/Apli-Ex is now a separate post-scan phase.
	var report *NativeScanReport
	if IsARMNativeELF(data) {
		report, _ = AnalyzeNativeGo(data)
	} else {
		report, err = ScanNativeWithRust(data)
	}
	rustScanRan := !IsARMNativeELF(data) && err == nil && report != nil
	if err != nil || report == nil {
		// Rust scanner unavailable (not linked) or failed вЂ” fall back to the
		// pure-Go ELF/PE/Mach-O analyzer so machine-code analysis still works
		// on every build without a native toolchain.
		if goRep, ok := AnalyzeNativeGo(data); ok {
			report = goRep
		} else {
			if err != nil {
				e.warn("native scan unavailable for %s: %v", path, err)
			}
			return
		}
	} else if rustScanRan {
		// Rust scan succeeded вЂ” corroborate and enrich it with the pure-Go
		// analyzer (entropy/packer detection, JNI surface, extra import/string
		// signals) so the machine-code verdict reflects both passes.
		if goRep, ok := AnalyzeNativeGo(data); ok {
			enrichNativeReport(report, goRep)
		}
	}
	refineNativePostMerge(report, data)
	refineNativeCrashHandlerImports(report, path)
	refineLibcxxRuntimeInventory(report, path, data)

	// Add hardening findings
	if strings.EqualFold(report.TargetFormat, "elf") && report.Verdict != "parse-error" {
		h := report.Hardening
		relro := h.Relro
		if relro == "" {
			relro = "unknown"
		}
		pie := nativeMitigationState(h.PIE)
		if !nativeReportContainsFinding(report, "elf-executable") {
			// No executable role: a shared object is position-independent
			// by construction, whatever a merged scanner guessed.
			pie = "not applicable to a shared object"
		}
		e.addFinding(path, types.SeverityInfo, fmt.Sprintf(
			"ELF hardening (%s): NX=%s, PIE=%s, RELRO=%s, BIND_NOW=%s, canary symbol=%s, FORTIFY symbol=%s, stripped=%s",
			report.TargetArch, nativeMitigationState(h.NX), pie, relro, nativeMitigationState(h.BindNow),
			nativeMitigationState(h.StackCanary), nativeMitigationState(h.FortifySource), nativeMitigationState(h.Stripped)))
	}
	// Hardening posture above is inventory. The scanner's Findings below
	// carry assessed weaknesses once, with format/applicability evidence.
	// Recreating findings from the summary booleans duplicates them and
	// mistakes an absent C symbol for a proven missing mitigation.

	// Add security findings
	for _, f := range report.Findings {
		severity := types.SeverityInfo
		switch f.Severity {
		case "medium":
			severity = types.SeverityMedium
		case "high", "critical":
			severity = types.SeverityHigh
		}

		assessment, category := f.Assessment, f.Category
		if isEngineLibraryAntiDebugString(f, path) {
			// Unity's crash handler reads /proc/self/status and ptrace
			// constants inside libunity.so/libil2cpp.so. In the engine
			// library itself those strings are runtime inventory, not an
			// app anti-debug gate.
			severity = types.SeverityInfo
			assessment = "inventory"
		}
		if f.ID == "elf-parse" && isAPKNativeLibraryPath(path) {
			// A structurally malformed ELF shipped as lib/<abi>/*.so is not
			// a truncated download - the loader rejects it outright. A
			// deliberately corrupted header (anti-parse mod-menu loaders do
			// exactly this) is the remaining explanation, so this one is
			// assessed behavior, not neutral format inventory.
			severity = types.SeverityMedium
			assessment, category = "behavior", "anti-analysis"
		}
		reason := fmt.Sprintf("[%s] %s: %s (Evidence: %s)", f.Category, f.Title, f.Description, f.Evidence)
		artifact := types.ArtifactFinding{
			Path:        path,
			Severity:    severity,
			Title:       f.Title,
			Description: f.Description,
			Reason:      reason,
			Stages:      append(append([]string(nil), f.Stages...), "native-id: "+f.ID, "native-category: "+category, "native-assessment: "+assessment),
		}
		if len(f.ContextReferences) > 0 {
			artifact.Reason = f.Title + ": " + f.Description
			artifact.Evidence = NativeContextEvidence(f.ContextReferences, path)
		}
		if f.Payload != nil {
			artifact.Payload = *f.Payload
		}
		e.addFindings([]types.ArtifactFinding{artifact})
	}

	// Static dropper battery: import-set hash, embedded-payload sections,
	// unsigned overlay and the resource-extraction combo. Runs on the raw
	// bytes regardless of which native scanner produced the report above.
	for _, f := range DropperSignalsForPE(data) {
		severity := types.SeverityInfo
		switch f.Severity {
		case "medium":
			severity = types.SeverityMedium
		case "high", "critical":
			severity = types.SeverityHigh
		}
		e.addFindings([]types.ArtifactFinding{{
			Path:     path,
			Severity: severity,
			Reason:   fmt.Sprintf("[%s] %s: %s", f.Category, f.Title, f.Description),
		}})
	}

	// Native crack points + embedded secrets (pure-Go symbol/string scan вЂ” works
	// without the Rust bridge).
	for _, cp := range DetectNativeCrackPoints(data, path) {
		if !isNativeProtectionString(cp) {
			e.addCrackPoint(cp)
		}
		e.addFindings([]types.ArtifactFinding{crackPointArtifact(cp, "native")})
	}
	// The APK-artifact extraction path has no CLI flag plumbed through it yet,
	// so it keeps the previous always-masked behavior. Numeric-PIN detection is
	// fallback-only вЂ” skip it when the Rust scan already covered the signal.
	e.addFindings(NativeSecretFindings(data, path, false, !rustScanRan))
}

// runWeaponization performs ML-Apli-Ex Phases 1-4 on high-confidence findings.
func (e *Extractor) runWeaponization(resultDir string) {
	// Resolve anchors through appconfig (env / exe dir / CWD fallback) instead
	// of a bare CWD-relative path that made behavior depend on launch dir.
	anchorPath := appconfig.Path("configs/aetrium_anchors.json")
	anchors, err := os.ReadFile(anchorPath)
	if err != nil {
		anchors, err = os.ReadFile(appconfig.Path("pkg/internal/configs/aetrium_anchors.json"))
	}
	if err != nil {
		// No on-disk file: fall back to the anchors baked into the binary.
		anchors = configs.AetriumAnchors()
	}
	if len(anchors) == 0 {
		return // No anchors, no Apli-Ex
	}

	// Look for machine-code files in the result directory and run the Aetrium pass
	for _, path := range e.NativeSoPaths {
		e.stateMu.Lock()
		data, cached := e.nativeData[path]
		e.stateMu.Unlock()
		if !cached {
			var err error
			data, err = readNativeFile(path)
			if err != nil {
				continue
			}
		}

		// Run the full 1-4 phase pipeline
		if IsARMNativeELF(data) {
			// ARM instruction analysis is owned by the Go engine. The
			// optional Rust graph dispatcher currently has no ARM decoder.
			continue
		}
		report, err := ScanNativeWithAetrium(data, anchors, true)
		if err != nil || report == nil {
			continue
		}

		for _, f := range report.Findings {
			if f.Category != "vulnerability" {
				continue
			}

			var severity types.Severity
			switch f.Severity {
			case "high", "critical":
				severity = types.SeverityHigh
			case "medium":
				severity = types.SeverityMedium
			default:
				severity = types.SeverityInfo
			}

			finding := types.ArtifactFinding{
				Path:     path,
				Severity: severity,
				Reason:   fmt.Sprintf("[ML-Apli-Ex] %s: %s", f.Title, f.Description),
				Stages:   f.Stages,
			}
			if f.Payload != nil {
				finding.Payload = *f.Payload
			}
			e.addFindings([]types.ArtifactFinding{finding})
		}
		// Free the retained bytes progressively; the map is dropped entirely
		// below so native payloads never outlive the weaponization pass.
		e.stateMu.Lock()
		delete(e.nativeData, path)
		e.stateMu.Unlock()
	}
	e.stateMu.Lock()
	e.nativeData = nil
	e.stateMu.Unlock()
}

// analyzePatch copies the patch to a temp dir and runs the full artifact
// analysis pass on it.
func (e *Extractor) analyzePatch(ctx context.Context, patchPath string) (string, error) {
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	default:
	}

	tempDir, err := os.MkdirTemp(e.TempDir, "patch_audit_*")
	if err != nil {
		return "", &LoaderError{Op: "mkdir_temp", err: err}
	}

	dst := filepath.Join(tempDir, filepath.Base(patchPath))
	if err := copyFile(patchPath, dst); err != nil {
		os.RemoveAll(tempDir)
		return "", &LoaderError{Op: "analyze_patch", Path: patchPath, err: err}
	}

	e.analyzeArtifacts(tempDir)
	return tempDir, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}

	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		os.Remove(dst)
		return copyErr
	}
	return closeErr
}

func (e *Extractor) addFinding(path string, severity types.Severity, reason string) {
	e.addFindings([]types.ArtifactFinding{{
		Path:     path,
		Severity: severity,
		Reason:   reason,
	}})
	e.warn("[%s] %s вЂ” %s", severity, filepath.Base(path), reason)
}

// addFindings appends pre-built findings under stateMu. analyzeNativeSo and
// the parallel decode goroutines all funnel through the locked helpers below
// because two DecodeAPK/PrepareInput callers may share one Extractor.
func (e *Extractor) addFindings(fs []types.ArtifactFinding) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	for _, f := range fs {
		if hasStage(f.Stages, "numeric-pin") {
			key := f.Reason + "|" + f.Payload
			if e.seenNumericPin == nil {
				e.seenNumericPin = make(map[string]bool, 8)
			}
			if e.seenNumericPin[key] {
				continue
			}
			e.seenNumericPin[key] = true
		}
		e.Findings = append(e.Findings, f)
		for _, stage := range f.Stages {
			marker, ok := strings.CutPrefix(stage, "native-id: str-")
			if !ok {
				continue
			}
			if e.nativeStringReferences == nil {
				e.nativeStringReferences = make(map[string]map[string]bool)
			}
			if e.nativeStringReferences[f.Path] == nil {
				e.nativeStringReferences[f.Path] = make(map[string]bool)
			}
			e.nativeStringReferences[f.Path][marker] = true
		}
	}
}

func hasStage(stages []string, want string) bool {
	for _, s := range stages {
		if s == want {
			return true
		}
	}
	return false
}

func (e *Extractor) addCrackPoint(cp types.CrackPoint) {
	e.stateMu.Lock()
	e.CrackPoints = append(e.CrackPoints, cp)
	e.stateMu.Unlock()
}

func (e *Extractor) addNativeSoPath(p string) {
	e.stateMu.Lock()
	e.NativeSoPaths = append(e.NativeSoPaths, p)
	e.stateMu.Unlock()
}

func (e *Extractor) setMeta(m *APKMeta) {
	e.stateMu.Lock()
	e.Meta = m
	e.stateMu.Unlock()
}

func (e *Extractor) findDEXFiles(dir string) []string {
	var dexFiles []string
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".dex") {
			dexFiles = append(dexFiles, path)
		}
		return nil
	})
	return dexFiles
}

func (e *Extractor) findAPKFiles(dir string) []string {
	var apkFiles []string
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".apk") {
			apkFiles = append(apkFiles, path)
		}
		return nil
	})
	return apkFiles
}

// supportedAnalysisExtensions вЂ” all artifact types worth preserving for analysis.
var supportedAnalysisExtensions = map[string]struct{}{
	".cfg": {}, ".conf": {}, ".env": {}, ".ini": {}, ".properties": {},
	".toml": {}, ".yaml": {}, ".yml": {},
	".java": {}, ".js": {}, ".json": {}, ".kt": {}, ".lua": {},
	".m": {}, ".mm": {}, ".mjs": {}, ".swift": {}, ".ts": {}, ".tsx": {},
	".htm": {}, ".html": {},
	".md": {}, ".txt": {},
	".mobileprovision": {}, ".plist": {}, ".strings": {},
	".sql":  {},
	".log":  {},
	".xml":  {},
	".vdex": {}, ".odex": {}, ".oat": {}, ".art": {}, ".prof": {},
	".patch": {}, ".diff": {},
}

var supportedAnalysisBasenames = map[string]struct{}{
	"androidmanifest.xml": {},
	"info.plist":          {},
}

func hasSupportedAnalysisFiles(dir string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || found || d.IsDir() {
			return nil
		}
		lname := strings.ToLower(d.Name())
		// The extractor's own metadata is written before this check and
		// must not count as input content (an archive whose every entry
		// was skipped would otherwise look analyzable).
		if lname == "omnisec-meta.json" {
			return nil
		}
		if _, ok := supportedAnalysisBasenames[lname]; ok {
			found = true
			return filepath.SkipAll
		}
		ext := strings.ToLower(filepath.Ext(lname))
		if _, ok := supportedAnalysisExtensions[ext]; ok {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func (e *Extractor) decompileDEX(ctx context.Context, dexPath string) (string, error) {
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	default:
	}

	tempDir, err := os.MkdirTemp(e.TempDir, "dex_analysis_*")
	if err != nil {
		return "", &LoaderError{Op: "mkdir_temp", err: err}
	}
	destination := filepath.Join(tempDir, filepath.Base(dexPath))
	if err := copyFile(dexPath, destination); err != nil {
		os.RemoveAll(tempDir)
		return "", &LoaderError{Op: "copy_dex", Path: dexPath, err: err}
	}
	e.ensurePlaceholderManifest(tempDir)
	return tempDir, nil
}

func (e *Extractor) generateSmaliFromDEX(parser *DEXParser, outputDir string) error {
	smaliDir := filepath.Join(outputDir, "smali")
	if err := e.generateSmaliIntoCached(context.Background(), parser, smaliDir, 0, true); err != nil {
		return err
	}
	e.ensurePlaceholderManifest(outputDir)
	return nil
}

func (e *Extractor) generateSmaliInto(parser *DEXParser, smaliDir string, workersCount int) error {
	return e.generateSmaliIntoCached(context.Background(), parser, smaliDir, workersCount, false)
}

func (e *Extractor) ensurePlaceholderManifest(outputDir string) {
	manifest := filepath.Join(outputDir, "AndroidManifest.xml")
	if _, err := os.Stat(manifest); os.IsNotExist(err) {
		placeholder := `<?xml version="1.0" encoding="utf-8"?>
<!-- Auto-generated placeholder -->
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
</manifest>`
		_ = os.WriteFile(manifest, []byte(placeholder), 0644)
	}
}

func (e *Extractor) warn(format string, args ...interface{}) {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	e.Warnings = append(e.Warnings, fmt.Sprintf(format, args...))
}

func (e *Extractor) GetWarnings() []string                { return e.Warnings }
func (e *Extractor) GetFindings() []types.ArtifactFinding { return e.Findings }
func (e *Extractor) SkippedAPKResources() int {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	return e.skippedAPKResources
}

// SkippedAPKEntries returns every APK entry omitted after bounded integrity
// checks. It includes resource entries and optional non-resource artifacts.
func (e *Extractor) SkippedAPKEntries() int {
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	return e.skippedAPKEntries
}

// GetCrackPoints returns license/premium/tamper gates discovered in JAR and
// native artifacts during extraction (parallel to GetFindings).
func (e *Extractor) GetCrackPoints() []types.CrackPoint { return e.CrackPoints }

func (e *Extractor) Cleanup(tempDir string) error {
	if tempDir == "" {
		return nil
	}
	return os.RemoveAll(tempDir)
}

func copyDir(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0755); err != nil {
		return err
	}
	for _, entry := range entries {
		srcPath := filepath.Join(src, entry.Name())
		dstPath := filepath.Join(dst, entry.Name())
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.IsDir() {
			if err := copyDir(srcPath, dstPath); err != nil {
				return err
			}
		} else {
			if err := copyFile(srcPath, dstPath); err != nil {
				return err
			}
		}
	}
	return nil
}

// decodeAndSaveManifest reads a freshly-extracted AndroidManifest.xml,
// detects whether it's binary AXML, and if so writes a plaintext
// sibling so downstream stages have an inspectable manifest. The
// original binary file is preserved alongside as ".bin" for callers
// that need it.
//
// Behaviour matrix:
//   - already plaintext в†’ no-op, returns (nil, nil)
//   - binary, decoded   в†’ writes <path>.bin (original) and rewrites
//     <path> with the rendered XML
//   - binary, error     в†’ leaves original intact, returns the error
//
// The structured Manifest is also returned so the caller can log it
// or feed it into the privacy / threat pipelines without re-parsing.
func decodeAndSaveManifest(path string) (*axml.Manifest, error) {
	data, err := boundedfile.ReadFile(path, maxXMLBytes)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if !axml.IsBinaryXML(data) {
		// Some apps ship plaintext manifests during dev builds; nothing
		// to decode.
		return nil, nil
	}

	manifest, err := axml.DecodeTolerant(data)
	if err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}

	// Preserve the original binary chunk for tools that need it.
	binPath := path + ".bin"
	if err := os.WriteFile(binPath, data, 0644); err != nil {
		return manifest, fmt.Errorf("save .bin: %w", err)
	}

	if err := os.WriteFile(path, manifest.XMLBytes, 0644); err != nil {
		return manifest, fmt.Errorf("write decoded: %w", err)
	}

	return manifest, nil
}

// decodeAndSaveARSC parses resources.arsc and writes a JSON sidecar so
// downstream tools can operate on resolved strings without re-parsing
// the binary table. The original file is preserved untouched (callers
// rebuilding the APK still need the binary form).
//
// The sidecar lives next to the binary as `resources.arsc.json`. We
// write it as compact JSON because the typical table is hundreds of
// kilobytes; pretty-printing roughly doubles that for no gain.
func decodeAndSaveARSC(path string) error {
	data, err := boundedfile.ReadFile(path, maxARSCBytes)
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	table, err := axml.ParseARSC(data)
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}

	// Also decode the manifest (if available next door) and resolve
	// its references against this table. This catches manifests that
	// were already extracted before the .arsc file in the zip walk.
	manifestPath := filepath.Join(filepath.Dir(path), "AndroidManifest.xml")
	if mdata, err := boundedfile.ReadFile(manifestPath, maxXMLBytes); err == nil && axml.IsBinaryXML(mdata) {
		// Already-decoded text manifest produces IsBinaryXML=false, so
		// this branch only fires on the rare fallback where the
		// AXMLв†’XML pass hadn't run yet.
		if m, err := axml.Decode(mdata); err == nil {
			axml.ResolveManifest(m, table)
			_ = os.WriteFile(manifestPath, m.XMLBytes, 0644)
		}
	} else if err == nil {
		// Manifest already plaintext: rewrite @0x references inline.
		_ = os.WriteFile(manifestPath, []byte(axmlRewriteText(string(mdata), table)), 0644)
	}

	jsonBytes, err := encodeARSCJSON(table)
	if err != nil {
		return fmt.Errorf("encode: %w", err)
	}

	// Export basic resources (strings, colors, dimens) to res/values/*.xml
	resDir := filepath.Join(filepath.Dir(path), "res")
	if err := axml.ExportTable(table, resDir); err != nil {
		return fmt.Errorf("export arsc to xml: %w", err)
	}

	return os.WriteFile(path+".json", jsonBytes, 0644)
}

// axmlRewriteText is a thin wrapper over the unexported rewrite helper
// in axml so we don't need to expose the regex internals.
func axmlRewriteText(xml string, table *axml.ResourceTable) string {
	// Apply via a temporary Manifest carrier so we reuse the same
	// rewrite path.
	m := &axml.Manifest{XMLBytes: []byte(xml)}
	axml.ResolveManifest(m, table)
	return string(m.XMLBytes)
}

func encodeARSCJSON(table *axml.ResourceTable) ([]byte, error) {
	return json.Marshal(table)
}

// isResourceXMLPath reports whether a zip entry name points at a
// binary XML resource that should be auto-decoded.
//
// We restrict the rewrite to paths under `res/` so we don't touch
// asset XMLs that authors deliberately ship as plaintext (e.g.
// network_security_config from `xml/` вЂ” already binary, but resource;
// vs HTML manifests under `assets/` вЂ” plaintext, must not be touched).
//
// AndroidManifest.xml is handled by its own branch upstream so it
// keeps the structured-decode side effects.
func isResourceXMLPath(zipPath string) bool {
	lower := strings.ToLower(zipPath)
	if !strings.HasSuffix(lower, ".xml") {
		return false
	}
	if strings.EqualFold(filepath.Base(zipPath), "AndroidManifest.xml") {
		return false
	}
	// Both forward and back slashes appear in well-formed APKs, but
	// the zip standard uses forward slashes; we still tolerate either.
	normalized := strings.ReplaceAll(lower, "\\", "/")
	return strings.HasPrefix(normalized, "res/")
}

// decodeAndSaveAXML attempts to interpret the file at `path` as binary
// AXML. On success, the file is rewritten in place with the rendered
// XML text. On failure (unparseable or already plaintext) the file is
// left as-is вЂ” this keeps the operation idempotent and safe to retry.
func decodeAndSaveAXML(path string) error {
	data, err := boundedfile.ReadFile(path, maxXMLBytes)
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if !axml.IsBinaryXML(data) {
		// Already plaintext or not an XML chunk at all; nothing to do.
		return nil
	}
	rendered, err := axml.Render(data)
	if err != nil {
		return fmt.Errorf("render: %w", err)
	}
	binPath := path + ".bin"
	_ = os.WriteFile(binPath, data, 0644)
	return os.WriteFile(path, []byte(rendered), 0644)
}

func isLikelyMachineCode(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".so", ".dll", ".exe", ".elf", ".dylib", ".bin", ".o", ".a", ".sys":
		return true
	}
	return false
}

func sanitizeWindowsPath(path string) string {
	if runtime.GOOS != "windows" {
		return path
	}
	normalized := strings.ReplaceAll(path, "\\", "/")
	segments := strings.Split(normalized, "/")
	for i, seg := range segments {
		segments[i] = sanitizeWindowsSegment(sanitizeReservedWindowsName(seg))
	}
	return strings.Join(segments, string(os.PathSeparator))
}

func sanitizeWindowsSegment(segment string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '<', '>', '"', '|', '?', '*':
			return '_'
		default:
			if r >= 0 && r < 0x20 {
				return '_'
			}
			return r
		}
	}, segment)
}

func sanitizeReservedWindowsName(name string) string {
	if runtime.GOOS != "windows" {
		return name
	}
	ext := filepath.Ext(name)
	baseNoExt := strings.TrimSuffix(name, ext)
	upper := strings.ToUpper(baseNoExt)

	switch upper {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return "_" + baseNoExt + ext
	}
	return name
}
