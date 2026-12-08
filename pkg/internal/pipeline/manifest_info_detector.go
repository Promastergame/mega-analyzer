// pkg/internal/pipeline/manifest_info_detector.go
package pipeline

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/manifestaudit"
	"mega-analyzer/pkg/internal/types"
)

// dangerousPermissions records Android's dangerous protection class. The grant
// model also depends on target/runtime API and is explained for each declaration.
var dangerousPermissions = map[string]struct{}{
	"android.permission.READ_CALENDAR":                   {},
	"android.permission.WRITE_CALENDAR":                  {},
	"android.permission.CAMERA":                          {},
	"android.permission.READ_CONTACTS":                   {},
	"android.permission.WRITE_CONTACTS":                  {},
	"android.permission.GET_ACCOUNTS":                    {},
	"android.permission.ACCESS_FINE_LOCATION":            {},
	"android.permission.ACCESS_COARSE_LOCATION":          {},
	"android.permission.ACCESS_BACKGROUND_LOCATION":      {},
	"android.permission.RECORD_AUDIO":                    {},
	"android.permission.READ_PHONE_STATE":                {},
	"android.permission.READ_PHONE_NUMBERS":              {},
	"android.permission.CALL_PHONE":                      {},
	"android.permission.ANSWER_PHONE_CALLS":              {},
	"android.permission.ADD_VOICEMAIL":                   {},
	"android.permission.USE_SIP":                         {},
	"android.permission.BODY_SENSORS":                    {},
	"android.permission.BODY_SENSORS_BACKGROUND":         {},
	"android.permission.SEND_SMS":                        {},
	"android.permission.RECEIVE_SMS":                     {},
	"android.permission.READ_SMS":                        {},
	"android.permission.RECEIVE_WAP_PUSH":                {},
	"android.permission.RECEIVE_MMS":                     {},
	"android.permission.READ_EXTERNAL_STORAGE":           {},
	"android.permission.WRITE_EXTERNAL_STORAGE":          {},
	"android.permission.MANAGE_EXTERNAL_STORAGE":         {},
	"android.permission.READ_MEDIA_IMAGES":               {},
	"android.permission.READ_MEDIA_VIDEO":                {},
	"android.permission.READ_MEDIA_AUDIO":                {},
	"android.permission.ACTIVITY_RECOGNITION":            {},
	"android.permission.READ_CALL_LOG":                   {},
	"android.permission.WRITE_CALL_LOG":                  {},
	"android.permission.PROCESS_OUTGOING_CALLS":          {},
	"android.permission.NEARBY_WIFI_DEVICES":             {},
	"android.permission.POST_NOTIFICATIONS":              {},
	"android.permission.READ_MEDIA_VISUAL_USER_SELECTED": {},
}

// These declarations have normal protection rather than dangerous/runtime
// protection. App-store policy and platform lifecycle restrictions are separate
// from the permission's protection class.
var normalManifestPermissions = map[string]struct{}{
	"android.permission.RECEIVE_BOOT_COMPLETED":              {},
	"android.permission.CHANGE_NETWORK_STATE":                {},
	"android.permission.FOREGROUND_SERVICE":                  {},
	"android.permission.FOREGROUND_SERVICE_CAMERA":           {},
	"android.permission.FOREGROUND_SERVICE_MICROPHONE":       {},
	"android.permission.FOREGROUND_SERVICE_LOCATION":         {},
	"android.permission.FOREGROUND_SERVICE_DATA_SYNC":        {},
	"android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION": {},
	"android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE": {},
	"android.permission.FOREGROUND_SERVICE_SPECIAL_USE":      {},
	"android.permission.QUERY_ALL_PACKAGES":                  {},
	"android.permission.USE_EXACT_ALARM":                     {},
}

// highRiskPermissions — permissions that pose elevated security/privacy risk.
var highRiskPermissions = map[string]struct{}{
	"android.permission.SYSTEM_ALERT_WINDOW":                {},
	"android.permission.WRITE_SETTINGS":                     {},
	"android.permission.REQUEST_INSTALL_PACKAGES":           {},
	"android.permission.REQUEST_DELETE_PACKAGES":            {},
	"android.permission.BIND_ACCESSIBILITY_SERVICE":         {},
	"android.permission.BIND_DEVICE_ADMIN":                  {},
	"android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": {},
	"android.permission.PACKAGE_USAGE_STATS":                {},
	"android.permission.READ_LOGS":                          {},
	"android.permission.SCHEDULE_EXACT_ALARM":               {},
}

// ManifestInfoDetector extracts comprehensive app metadata, security attributes,
// permissions (with risk classification) from AndroidManifest.xml. Component
// inventory is owned by the structured manifest bridge.
type ManifestInfoDetector struct {
	// Core metadata
	manifestPkgRe  *regexp.Regexp
	appLabelRe     *regexp.Regexp
	versionCodeRe  *regexp.Regexp
	versionNameRe  *regexp.Regexp
	sharedUserIdRe *regexp.Regexp

	// SDK versions
	minSdkRe    *regexp.Regexp
	targetSdkRe *regexp.Regexp

	// Application-level security attributes
	debuggableRe       *regexp.Regexp
	allowBackupRe      *regexp.Regexp
	cleartextTrafficRe *regexp.Regexp
	networkSecConfigRe *regexp.Regexp

	// Permissions
	permRe *regexp.Regexp

	maxPerms int
}

func NewManifestInfoDetector() *ManifestInfoDetector {
	return &ManifestInfoDetector{
		// Core metadata from <manifest ...>
		manifestPkgRe:  regexp.MustCompile(`(?is)<manifest[^>]*\bpackage\s*=\s*"([^"]+)"`),
		versionCodeRe:  regexp.MustCompile(`(?is)<manifest[^>]*\bandroid:versionCode\s*=\s*"([^"]+)"`),
		versionNameRe:  regexp.MustCompile(`(?is)<manifest[^>]*\bandroid:versionName\s*=\s*"([^"]+)"`),
		sharedUserIdRe: regexp.MustCompile(`(?is)<manifest[^>]*\bandroid:sharedUserId\s*=\s*"([^"]+)"`),

		// Application tag attributes
		appLabelRe:         regexp.MustCompile(`(?is)<application[^>]*\bandroid:label\s*=\s*"([^"]+)"`),
		debuggableRe:       regexp.MustCompile(`(?is)<application[^>]*\bandroid:debuggable\s*=\s*"(true)"`),
		allowBackupRe:      regexp.MustCompile(`(?is)<application[^>]*\bandroid:allowBackup\s*=\s*"(true)"`),
		cleartextTrafficRe: regexp.MustCompile(`(?is)<application[^>]*\bandroid:usesCleartextTraffic\s*=\s*"(true)"`),
		networkSecConfigRe: regexp.MustCompile(`(?is)<application[^>]*\bandroid:networkSecurityConfig\s*=\s*"([^"]+)"`),

		// SDK versions
		minSdkRe:    regexp.MustCompile(`(?is)<uses-sdk[^>]*\bandroid:minSdkVersion\s*=\s*"([^"]+)"`),
		targetSdkRe: regexp.MustCompile(`(?is)<uses-sdk[^>]*\bandroid:targetSdkVersion\s*=\s*"([^"]+)"`),

		// Permissions: both uses-permission and uses-permission-sdk-23
		permRe: regexp.MustCompile(`(?is)<uses-permission(?:-sdk-23)?\s[^>]*\bandroid:name\s*=\s*"([^"]+)"`),

		maxPerms: 100,
	}
}

func (d *ManifestInfoDetector) Name() string { return "manifest_info" }

func (d *ManifestInfoDetector) SupportsFile(fileType types.FileType, path string) bool {
	return fileType == types.FileTypeXML && d.isAndroidManifest(path)
}

func (d *ManifestInfoDetector) Detect(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	if ctx.FileType != types.FileTypeXML {
		return
	}
	if !d.isAndroidManifest(ctx.Path) {
		return
	}

	d.extractManifestMeta(ctx, analysis)
	d.extractAppAttributes(ctx, analysis)
	d.extractSdkVersions(ctx, analysis)
	d.extractPermissions(ctx, analysis)
}

// isAndroidManifest checks if the file path ends with AndroidManifest.xml
// preceded by a path separator (or is exactly the filename).
func (d *ManifestInfoDetector) isAndroidManifest(path string) bool {
	return isAndroidManifestPath(path)
}

// isAndroidManifestPath is the package-level form of the check above so the
// pipeline can recognise the manifest before any detector runs.
func isAndroidManifestPath(path string) bool {
	lower := strings.ToLower(path)
	const target = "androidmanifest.xml"
	if !strings.HasSuffix(lower, target) {
		return false
	}
	// Ensure it's a full filename, not e.g. "xandroidmanifest.xml"
	if len(lower) == len(target) {
		return true
	}
	preceding := lower[len(lower)-len(target)-1]
	return preceding == '/' || preceding == '\\'
}

// extractManifestMeta extracts package name, versionCode, versionName, sharedUserId from <manifest>.
func (d *ManifestInfoDetector) extractManifestMeta(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	type metaEntry struct {
		re   *regexp.Regexp
		desc string
	}
	entries := []metaEntry{
		{d.manifestPkgRe, "Manifest package name"},
		{d.versionCodeRe, "Version code"},
		{d.versionNameRe, "Version name"},
		{d.sharedUserIdRe, "Shared user ID"},
	}
	for _, e := range entries {
		if m := e.re.FindSubmatchIndex(ctx.Content); len(m) >= 4 {
			val := string(ctx.Content[m[2]:m[3]])
			line := lineAt(ctx.LineOffsets, m[0])
			suspicious := e.desc == "Shared user ID"
			analysis.Matches = append(analysis.Matches, newMatch(
				types.CategoryManifestInfo,
				analysis.Path, line,
				e.desc, val, suspicious,
			))
		}
	}
}

// extractAppAttributes extracts security-sensitive attributes from <application>.
func (d *ManifestInfoDetector) extractAppAttributes(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	// Application label (informational)
	if m := d.appLabelRe.FindSubmatchIndex(ctx.Content); len(m) >= 4 {
		label := string(ctx.Content[m[2]:m[3]])
		if ctx.Job.Path != "" {
			label = manifestaudit.ResolveAppLabel(filepath.Dir(ctx.Job.Path), label)
		}
		line := lineAt(ctx.LineOffsets, m[0])
		analysis.Matches = append(analysis.Matches, newMatch(
			types.CategoryManifestInfo,
			analysis.Path, line,
			"Application label", label, false,
		))
	}

	// Debuggable (critical security issue)
	if m := d.debuggableRe.FindSubmatchIndex(ctx.Content); len(m) >= 4 {
		line := lineAt(ctx.LineOffsets, m[0])
		analysis.Matches = append(analysis.Matches, newMatch(
			types.CategoryManifestInfo,
			analysis.Path, line,
			"Application is debuggable", "android:debuggable=true", true,
		))
	}

	// allowBackup (security concern)
	if m := d.allowBackupRe.FindSubmatchIndex(ctx.Content); len(m) >= 4 {
		line := lineAt(ctx.LineOffsets, m[0])
		analysis.Matches = append(analysis.Matches, newMatch(
			types.CategoryManifestInfo,
			analysis.Path, line,
			// A hardening note, not a crack indicator — never critical.
			"Application allows backup", "android:allowBackup=true", false,
		))
	}

	// Cleartext traffic
	if m := d.cleartextTrafficRe.FindSubmatchIndex(ctx.Content); len(m) >= 4 {
		line := lineAt(ctx.LineOffsets, m[0])
		analysis.Matches = append(analysis.Matches, newMatch(
			types.CategoryManifestInfo,
			analysis.Path, line,
			"Cleartext traffic allowed", "android:usesCleartextTraffic=true", true,
		))
	}

	// Network security config (informational)
	if m := d.networkSecConfigRe.FindSubmatchIndex(ctx.Content); len(m) >= 4 {
		val := string(ctx.Content[m[2]:m[3]])
		line := lineAt(ctx.LineOffsets, m[0])
		analysis.Matches = append(analysis.Matches, newMatch(
			types.CategoryManifestInfo,
			analysis.Path, line,
			"Network security config", val, false,
		))
	}
}

// extractSdkVersions extracts minSdkVersion and targetSdkVersion.
func (d *ManifestInfoDetector) extractSdkVersions(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	if m := d.minSdkRe.FindSubmatchIndex(ctx.Content); len(m) >= 4 {
		val := string(ctx.Content[m[2]:m[3]])
		line := lineAt(ctx.LineOffsets, m[0])
		analysis.Matches = append(analysis.Matches, newMatch(
			types.CategoryManifestInfo,
			analysis.Path, line,
			"Min SDK version", val, false,
		))
	}
	if m := d.targetSdkRe.FindSubmatchIndex(ctx.Content); len(m) >= 4 {
		val := string(ctx.Content[m[2]:m[3]])
		line := lineAt(ctx.LineOffsets, m[0])
		analysis.Matches = append(analysis.Matches, newMatch(
			types.CategoryManifestInfo,
			analysis.Path, line,
			"Target SDK version", val, false,
		))
	}
}

// extractPermissions extracts uses-permission and uses-permission-sdk-23 entries
// with deduplication and risk classification.
func (d *ManifestInfoDetector) extractPermissions(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	matches := d.permRe.FindAllSubmatchIndex(ctx.Content, d.maxPerms)
	if len(matches) == 0 {
		return
	}

	seen := make(map[string]struct{}, len(matches))
	targetSDK := 0
	if target := d.targetSdkRe.FindSubmatch(ctx.Content); len(target) == 2 {
		targetSDK, _ = strconv.Atoi(string(target[1]))
	}
	for _, m := range matches {
		if len(m) < 4 {
			continue
		}
		perm := string(bytes.TrimSpace(ctx.Content[m[2]:m[3]]))
		if perm == "" {
			continue
		}
		if _, ok := seen[perm]; ok {
			continue
		}
		seen[perm] = struct{}{}

		line := lineAt(ctx.LineOffsets, m[0])

		// Classify risk level
		desc, _ := d.classifyPermission(perm)

		match := newMatch(
			types.CategoryManifestPermission,
			analysis.Path, line,
			desc, perm, false,
		)
		match.Score = 0
		match.Metadata["finding_kind"] = "inventory"
		match.Metadata["permission_class"] = desc
		if _, normal := normalManifestPermissions[perm]; normal {
			match.Metadata["protection_level"] = "normal"
		} else if _, dangerous := dangerousPermissions[perm]; dangerous {
			match.Metadata["protection_level"] = "dangerous"
		}
		match.Metadata["grant_status"] = "not_established"
		match.EvidenceType = "permission_declaration"
		match.Explanation = &finding.Explanation{Status: "observation", Summary: desc + ": " + perm,
			Limitations: []string{"A manifest declaration does not establish a granted permission, API use, collection, transmission or malware behavior."}}
		if _, dangerous := dangerousPermissions[perm]; dangerous {
			model := "unknown_platform_and_target"
			grantNote := "The permission grant model depends on the effective target SDK and the Android version running the app; current grants are not available in static manifest evidence."
			if targetSDK > 0 && targetSDK < 23 {
				model = "legacy_target_compatibility"
				grantNote = "This legacy target normally uses install-time or compatibility grants for dangerous permissions. Platform restrictions, revocation and the current grant state still require runtime evidence."
			} else if targetSDK >= 23 {
				model = "runtime_on_android_6_plus"
				grantNote = "For this target, dangerous permissions normally use runtime requests on Android 6.0 and later. Earlier platforms and permission-specific restrictions may differ; a declaration is not a grant."
			}
			match.Metadata["permission_grant_model"] = model
			match.Explanation.Limitations = append(match.Explanation.Limitations, grantNote)
		}
		analysis.Matches = append(analysis.Matches, match)
	}
}

// classifyPermission returns (description, isSuspicious) based on permission risk level.
func (d *ManifestInfoDetector) classifyPermission(perm string) (string, bool) {
	if _, ok := normalManifestPermissions[perm]; ok {
		return "Normal permission declaration", false
	}
	if _, ok := highRiskPermissions[perm]; ok {
		return "High-risk permission", true
	}
	if _, ok := dangerousPermissions[perm]; ok {
		return "Dangerous permission declaration", true
	}
	return "Declared permission", false
}
