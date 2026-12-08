package pipeline

// Structural detectors distilled from the Mamont/RADAR conveyor case
// (November 2026): com.salacazi.dowarojani / com.zbdguujx.wqkoddpcub builds.
//
// Each check preserves a distinct fact. Generic TV/account declarations stay
// inventory; exact process templates corroborate suspicious combinations.
//
//   - LEANBACK-only launcher: the manifest exposes the app exclusively to
//     Android TV (android.intent.category.LEANBACK_LAUNCHER) while no
//     activity carries the phone LAUNCHER category. This is normal for TV apps.
//   - Account authenticator: a service handling
//     android.accounts.AccountAuthenticator lets the app plant entries in
//     the system AccountManager. The declaration does not establish account
//     creation or execution of a persistence mechanism.
//   - Conveyor service-process template: services pinned to processes named
//     ":vnc_Svc_54206b33" / ":net_Svc_54206b33". The package name is
//     randomized per build, but the service-process template is a builder
//     constant — package-name rules miss the family, this does not.
//
// The ABI install-tripwire check lives in evaluateAbiTripwire (pipeline
// stage): lib/x86_64 carrying only stub-sized .so files while ARM ABIs
// carry real code makes the APK refuse to install on x86 emulators.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const (
	manifestMainAction  = "android.intent.action.MAIN"
	manifestLauncherCat = "android.intent.category.LAUNCHER"
	manifestLeanbackCat = "android.intent.category.LEANBACK_LAUNCHER"
	authenticatorAction = "android.accounts.AccountAuthenticator"

	// ABI tripwire thresholds: a stub ABI never exceeds 8 KiB per .so, real
	// code ABIs carry at least one library well above it. The live sample
	// shipped a 67-byte x86_64 stub against a 917 KB arm64-v8a set.
	abiStubMaxBytes = 8 << 10
	abiRealMinBytes = 512 << 10
)

// conveyorSvcProcessRe matches the RADAR/Mamont builder service-process
// template: ":vnc_Svc_54206b33", ":net_Svc_54206b33". Only these module
// prefixes are anchored so ordinary multi-process apps never match.
var conveyorSvcProcessRe = regexp.MustCompile(`^:(vnc|net|ws|rtmp)_Svc_([0-9a-fA-F]{6,16})$`)

// ConveyorManifestDetector reports builder-template shapes in the manifest.
type ConveyorManifestDetector struct{}

func NewConveyorManifestDetector() *ConveyorManifestDetector { return &ConveyorManifestDetector{} }

func (d *ConveyorManifestDetector) Name() string { return "conveyor_manifest" }

func (d *ConveyorManifestDetector) SupportsFile(fileType types.FileType, path string) bool {
	return fileType == types.FileTypeXML && isAndroidManifestPath(path)
}

func (d *ConveyorManifestDetector) Detect(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	if ctx.FileType != types.FileTypeXML || !isAndroidManifestPath(ctx.Path) {
		return
	}
	manifest, err := bridgeDecodeManifest(ctx.Content)
	if err != nil || manifest == nil || manifest.Package == "" {
		return
	}
	supp := bridgeCollectSupplements(ctx.Content)
	if len(manifest.XMLBytes) > 0 {
		supp = bridgeCollectSupplements(manifest.XMLBytes)
	}
	var processEvidence, accountEvidence []finding.Evidence
	processModules := make(map[string]map[string]bool)
	for _, svc := range manifest.Services {
		if svc.Enabled != nil && !*svc.Enabled {
			continue
		}
		loc := finding.Location{File: analysis.Path, Line: bridgeComponentLine(supp, ctx, svc.Name)}
		if parts := conveyorSvcProcessRe.FindStringSubmatch(svc.Process); parts != nil {
			processEvidence = append(processEvidence, finding.NewEvidence("manifest_service_process", "Service process declaration", svc.Name+" process="+svc.Process, loc))
			if processModules[parts[2]] == nil {
				processModules[parts[2]] = make(map[string]bool)
			}
			processModules[parts[2]][parts[1]] = true
		}
		for _, filter := range svc.IntentFilts {
			for _, action := range filter.Actions {
				if action == authenticatorAction {
					accountEvidence = append(accountEvidence, finding.NewEvidence("manifest_authenticator", "Account authenticator service declaration", svc.Name+" action="+authenticatorAction+" permission="+svc.Permission, loc))
				}
			}
		}
	}
	tvRequired := false
	for _, feature := range manifest.UsesFeatures {
		tvRequired = tvRequired || feature.Name == "android.software.leanback" && feature.Required
	}

	// ── LEANBACK-only launcher: invisible on phone launchers ──────────────
	hasPhoneLauncher, hasLeanback := false, false
	var launcherEvidence []finding.Evidence
	for _, a := range manifest.Activities {
		if a.Enabled != nil && !*a.Enabled {
			continue
		}
		for _, f := range a.IntentFilts {
			var hasMain, hasLauncher, hasLB bool
			for _, act := range f.Actions {
				if act == manifestMainAction {
					hasMain = true
				}
			}
			for _, c := range f.Categories {
				if c == manifestLauncherCat {
					hasLauncher = true
				}
				if c == manifestLeanbackCat {
					hasLB = true
				}
			}
			if hasMain && hasLauncher {
				hasPhoneLauncher = true
			}
			if hasMain && hasLB {
				hasLeanback = true
				launcherEvidence = append(launcherEvidence, finding.NewEvidence("manifest_launcher", "MAIN and LEANBACK_LAUNCHER occur in the same intent filter", a.Name+" MAIN + "+manifestLeanbackCat, finding.Location{File: analysis.Path, Line: bridgeComponentLine(supp, ctx, a.Name)}))
			}
		}
	}
	if hasLeanback && !hasPhoneLauncher {
		severity := types.SeverityInfo
		if !tvRequired && len(processEvidence) > 0 && len(accountEvidence) > 0 {
			severity = types.SeverityMedium
		}
		evidence := append(append(append([]finding.Evidence(nil), launcherEvidence...), processEvidence...), accountEvidence...)
		appendConveyorFinding(analysis, "android.manifest.leanback_only_launcher", "TV launcher declared without a phone launcher", "leanback_only_launcher",
			"MAIN/LEANBACK_LAUNCHER is declared without MAIN/LAUNCHER in any activity or alias. A TV application normally has this shape. Co-present service-process fingerprints and an account authenticator support a suspicious phone-visibility configuration, but device targeting and runtime hiding are unverified.", severity, evidence)
	}

	// ── Conveyor service-process template ─────────────────────────────────
	for _, svc := range manifest.Services {
		if svc.Enabled != nil && !*svc.Enabled || !conveyorSvcProcessRe.MatchString(svc.Process) {
			continue
		}
		severity := types.SeverityInfo
		parts := conveyorSvcProcessRe.FindStringSubmatch(svc.Process)
		if len(processModules[parts[2]]) >= 2 {
			severity = types.SeverityHigh
		} else if hasLeanback && !hasPhoneLauncher && !tvRequired || len(accountEvidence) > 0 {
			severity = types.SeverityMedium
		}
		evidence := append(append(append([]finding.Evidence(nil), processEvidence...), launcherEvidence...), accountEvidence...)
		appendConveyorFinding(analysis, "android.manifest.conveyor_service_process", "Conveyor service-process template fingerprint", svc.Process,
			"A service uses the exact :module_Svc_hex process template observed in conveyor builds. Matching module pairs with one suffix strengthen this fingerprint. A process name alone does not prove malware-family attribution or execution.", severity, evidence)
	}

	// ── AccountManager authenticator ──────────────────────────────────────
	for _, svc := range manifest.Services {
		if svc.Enabled != nil && !*svc.Enabled {
			continue
		}
		found := false
		for _, f := range svc.IntentFilts {
			for _, act := range f.Actions {
				if act == authenticatorAction {
					found = true
				}
			}
		}
		if !found {
			continue
		}
		severity := types.SeverityInfo
		if !tvRequired && len(processEvidence) > 0 && hasLeanback && !hasPhoneLauncher {
			severity = types.SeverityMedium
		}
		evidence := append(append(append([]finding.Evidence(nil), accountEvidence...), processEvidence...), launcherEvidence...)
		appendConveyorFinding(analysis, "android.manifest.account_authenticator", "Account authenticator service declaration", authenticatorAction,
			"A service handles android.accounts.AccountAuthenticator. This is normal for account and sync providers. Its combination with a conveyor service-process fingerprint and TV-only launcher is suspicious context; no account creation, impersonated account name or persistence execution is established by the manifest.", severity, evidence)
	}
}

func appendConveyorFinding(analysis *types.FileAnalysis, rule, title, identity, description string, severity types.Severity, evidence []finding.Evidence) {
	kind, status := "inventory", "observation"
	if severity >= types.SeverityMedium {
		kind, status = "malware", "heuristic"
	}
	line := 0
	if len(evidence) > 0 {
		line = evidence[0].Location.Line
	}
	category := types.CategoryManifestInfo
	if kind == "malware" {
		category = types.CategoryMalware
	}
	m := newMatch(category, analysis.Path, line, description, identity, false)
	m.Severity, m.Score, m.EvidenceType, m.Confidence = severity, 0, "manifest_structure", "high"
	// A corroborated assessment needs its own detector weight: the FP stage
	// rejects score-zero records before typed finding construction.
	if severity == types.SeverityMedium {
		m.Score = 7
	} else if severity >= types.SeverityHigh {
		m.Score = 9
	}
	m.Metadata = map[string]string{"rule_id": rule, "title": title, "detector": "conveyor_manifest", "finding_kind": kind}
	m.Evidence = evidence
	m.Explanation = &finding.Explanation{Status: status, Summary: description, Limitations: []string{"Static manifest declarations do not establish execution or a specific malware operator."}}
	analysis.Matches = append(analysis.Matches, m)
}

// evaluateAbiTripwire detects the install-time anti-emulator tripwire: the
// APK ships real native code for ARM ABIs while x86/x86_64 receive only
// stub-sized libraries. PackageManager then refuses the install on x86
// emulators (INSTALL_FAILED_NO_MATCHING_ABIS) before a single instruction
// of the app ever runs. Runs as a pipeline stage over the extracted tree.
func (p *Pipeline) evaluateAbiTripwire() {
	if p.result == nil {
		return
	}
	root := p.result.TargetDir
	if root == "" {
		return
	}
	abis, err := os.ReadDir(filepath.Join(root, "lib"))
	if err != nil {
		return
	}

	maxSize := make(map[string]int64, 4)
	for _, abi := range abis {
		if !abi.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(root, "lib", abi.Name()))
		if err != nil {
			continue
		}
		var mx int64
		for _, f := range files {
			if f.IsDir() {
				continue
			}
			info, err := f.Info()
			if err != nil {
				continue
			}
			if info.Size() > mx {
				mx = info.Size()
			}
		}
		if mx > 0 {
			maxSize[abi.Name()] = mx
		}
	}

	stub := func(abi string) bool { m, ok := maxSize[abi]; return ok && m <= abiStubMaxBytes }
	real := func(abi string) bool { m, ok := maxSize[abi]; return ok && m >= abiRealMinBytes }

	x86Stub := stub("x86_64") || stub("x86")
	armReal := real("arm64-v8a") || real("armeabi-v7a")
	if !x86Stub || !armReal {
		return
	}

	abisList := make([]string, 0, len(maxSize))
	for abi, m := range maxSize {
		abisList = append(abisList, fmt.Sprintf("%s max %d B", abi, m))
	}
	sort.Strings(abisList)

	p.result.ArtifactFindings = append(p.result.ArtifactFindings, types.ArtifactFinding{
		Path:     "lib/",
		Severity: types.SeverityHigh,
		Reason: "Install-time emulator tripwire: x86/x86_64 native libraries are stub-sized while ARM ABIs carry real code (" +
			strings.Join(abisList, "; ") +
			"). The build fails with INSTALL_FAILED_NO_MATCHING_ABIS on x86 emulators before any code runs — installer-level anti-analysis.",
	})
	p.result.Stats.TotalMatches++
}
