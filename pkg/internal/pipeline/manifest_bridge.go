// pkg/internal/pipeline/manifest_bridge.go
//
// Manifest vulnerability detector — unified on the binary-AXML
// manifestaudit module (roadmap task #3).
//
// This file replaces the retired byte-scanner (VulnManifestDetector text
// scans: indexManifestTag / manifestAttrValue / detectExportedComponents).
// All detection semantics now come from one structured parse:
//
//	content -> axml.Manifest -> manifestaudit.Audit -> pipeline findings
//
// Mapping (old byte-scanner check -> new source):
//
//	usesCleartextTraffic="true"      -> ApplicationPolicy.Cleartext (declared && effective)
//	allowBackup="true"               -> ApplicationPolicy.AllowBackup (declared && effective)
//	privileged/sensitive permissions -> axml.Manifest.Permissions (uses-permission list)
//	exported components (explicit)   -> Report.ExportedComponents (ExportedDeclared=true, no permission gate)
//	exported components (implicit)   -> Report.ExportedComponents (no exported attr + intent-filter)
//	Android-12 missing exported      -> same implicit branch gated on effective targetSdk >= 31
//	StrandHogg (taskAffinity="")     -> per-component XML attributes + manifestaudit APK-TASK-001
//	hostless custom-scheme deep link -> Report.ExportedComponents[].DeepLinks (custom scheme, empty host)
//
// Launcher exemption is preserved: an activity carrying both
// android.intent.action.MAIN and android.intent.category.LAUNCHER must be
// reachable for the app to start and is never flagged.
//
// Where manifestaudit is more precise than the old text scans its semantics
// win:
//   - effective exported rules come from the real Android default-export
//     model (including provider default-export on targetSdk < 17, which the
//     byte scanner missed entirely),
//   - cleartext honours a networkSecurityConfig override instead of blindly
//     trusting the attribute,
//   - attribute matching is namespace- and case-exact instead of lowercased
//     substring search.
//
// One narrow supplementary XML walk (encoding/xml, fully structured — NOT a
// byte scan) collects the only two facts the axml component model does not
// carry: android:readPermission / android:writePermission on providers
// (permission-gate exemption parity) and the declared-empty
// android:taskAffinity + android:allowTaskReparenting pair (the classic
// StrandHogg shape from CVE-2020-0096, which needs attribute *presence* and
// cannot be recovered from the decoded model). The same walk also records
// element offsets so findings keep accurate line numbers.
package pipeline

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"mega-analyzer/pkg/internal/finding"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/manifestaudit"
	"mega-analyzer/pkg/internal/types"
)

// ═══════════════════════════════════════════════════════════════════════════════
// MANIFEST VULNERABILITY DETECTOR (binary-AXML bridge)
// ═══════════════════════════════════════════════════════════════════════════════

type VulnManifestDetector struct{}

func NewVulnManifestDetector() *VulnManifestDetector { return &VulnManifestDetector{} }

func (d *VulnManifestDetector) Name() string { return "vuln_manifest" }

func (d *VulnManifestDetector) SupportsFile(fileType types.FileType, path string) bool {
	return fileType == types.FileTypeXML && strings.HasSuffix(strings.ToLower(path), "androidmanifest.xml")
}

func (d *VulnManifestDetector) Detect(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	if ctx.FileType != types.FileTypeXML {
		return
	}
	p := strings.ToLower(analysis.Path)
	if !strings.HasSuffix(p, "androidmanifest.xml") {
		return
	}

	manifest, err := bridgeDecodeManifest(ctx.Content)
	if err != nil || manifest == nil {
		// Unparseable manifest: the retired byte scanner would have produced
		// best-effort substring hits here, but a manifest that is not even
		// well-formed XML carries no trustworthy attribute semantics. The
		// decode-tree path always hands us rendered text, so this only fires
		// on genuinely broken input.
		return
	}

	report := manifestaudit.Audit(analysis.Path, manifest)
	supp := bridgeCollectSupplements(ctx.Content)

	d.bridgeApplicationFlags(report, supp, ctx, analysis)
	d.bridgePermissionFlags(manifest, supp, ctx, analysis)
	d.bridgeExportedComponents(report, supp, ctx, analysis)
	d.bridgeManifestCapabilities(manifest, supp, ctx, analysis)
	d.bridgeDefaultSMSRole(report, supp, ctx, analysis)
	d.bridgeManifestEntryDetails(report, supp, ctx, analysis)
	detectManifestVisibility(manifest, supp, ctx, analysis)
	d.bridgeStrandHogg(report, supp, ctx, analysis)
	d.bridgeHostlessDeepLinks(report, supp, ctx, analysis)
	d.bridgeUnverifiedAppLinks(report, supp, ctx, analysis)
}

// bridgeManifestCapabilities reports declarations as declarations. Even a
// receiver/filter/permission combination does not establish handler execution,
// an actual runtime permission grant, or an SMS interception implementation.
func (d *VulnManifestDetector) bridgeManifestCapabilities(manifest *axml.Manifest, supp *manifestBridgeSupplements, ctx *FileDetectContext, analysis *types.FileAnalysis) {
	permissions := make(map[string]bool, len(manifest.Permissions))
	for _, permission := range manifest.Permissions {
		permissions[permission] = true
	}
	var sms, boot []string
	firstSMSLine := 1
	for _, receiver := range manifest.Receivers {
		if receiver.Enabled != nil && !*receiver.Enabled {
			continue
		}
		for _, filter := range receiver.IntentFilts {
			for _, action := range filter.Actions {
				switch action {
				case "android.provider.Telephony.SMS_RECEIVED":
					if len(sms) == 0 {
						firstSMSLine = bridgeComponentLine(supp, ctx, receiver.Name)
					}
					sms = append(sms, receiver.Name)
				case "android.intent.action.BOOT_COMPLETED":
					boot = append(boot, receiver.Name)
				}
			}
		}
	}
	if permissions["android.permission.RECEIVE_SMS"] && permissions["android.permission.RECEIVE_BOOT_COMPLETED"] && len(sms) > 0 && len(boot) > 0 {
		sort.Strings(sms)
		sort.Strings(boot)
		description := "The manifest declares RECEIVE_SMS and RECEIVE_BOOT_COMPLETED, an SMS_RECEIVED receiver filter and a BOOT_COMPLETED receiver filter. These are declared entry points, not evidence that SMS contents are handled, sent, blocked or transmitted."
		match := newMatch(types.CategoryManifestCapability, analysis.Path, firstSMSLine,
			description, "SMS_RECEIVED and BOOT_COMPLETED receiver declarations", false)
		match.Severity = types.SeverityInfo
		match.Score = 0
		match.EvidenceType = "manifest_receiver_capability"
		match.Metadata = map[string]string{
			"rule_id": "manifest.sms_boot_receiver_declarations", "finding_kind": "inventory",
			"title": "SMS and boot receiver declarations", "grant_status": "not_established",
			"sms_receivers": strings.Join(sms, ", "), "boot_receivers": strings.Join(boot, ", "),
			"sms_action": "android.provider.Telephony.SMS_RECEIVED", "boot_action": "android.intent.action.BOOT_COMPLETED",
		}
		match.Explanation = &finding.Explanation{Status: "observation", Summary: description,
			Conditions: []string{"Declared android.permission.RECEIVE_SMS", "Declared android.permission.RECEIVE_BOOT_COMPLETED",
				"SMS_RECEIVED receiver(s): " + strings.Join(sms, ", "), "BOOT_COMPLETED receiver(s): " + strings.Join(boot, ", ")},
			Limitations: []string{"Static declarations do not establish runtime delivery, enabled state after installation, granted permissions, available handler code or malicious intent."},
			NextChecks:  []string{"Inspect the declared receiver implementations and their calls for SMS parsing, forwarding or persistence behavior."}}
		analysis.Matches = append(analysis.Matches, match)
	}

	// Namespace differences can describe an embedded library, a renamed app or
	// shell code. Limit this observation to explicit system-like component names;
	// ordinary third-party library components do not by themselves need a warning.
	if manifest.Package == "" {
		return
	}
	componentNames := make(map[string]bool)
	for _, components := range [][]axml.Component{manifest.Activities, manifest.Services, manifest.Receivers, manifest.Providers} {
		for _, component := range components {
			name := component.Name
			if strings.HasPrefix(name, manifest.Package+".") || (!strings.HasPrefix(name, "com.android.") && !strings.HasPrefix(name, "android.")) {
				continue
			}
			componentNames[name] = true
		}
	}
	if len(componentNames) == 0 {
		return
	}
	names := make([]string, 0, len(componentNames))
	for name := range componentNames {
		names = append(names, name)
	}
	sort.Strings(names)
	description := fmt.Sprintf("Application ID %s declares components with system-like class namespaces outside that ID: %s. Component class names and Android package identity are separate.", manifest.Package, strings.Join(names, ", "))
	match := newMatch(types.CategoryNamespaceObservation, analysis.Path, bridgeComponentLine(supp, ctx, names[0]),
		description, strings.Join(names, ", "), false)
	match.Severity = types.SeverityInfo
	match.Score = 0
	match.EvidenceType = "manifest_component_namespace"
	match.Metadata = map[string]string{"rule_id": "manifest.system_like_component_namespaces", "finding_kind": "inventory",
		"title": "System-like component namespaces differ from application ID", "application_id": manifest.Package,
		"component_names": strings.Join(names, ", ")}
	match.Explanation = &finding.Explanation{Status: "observation", Summary: description,
		Limitations: []string{"This naming difference does not establish impersonation, platform signing, a system UID, privileged installation or malicious intent."},
		NextChecks:  []string{"Compare the app label, certificate and component implementations with the claimed application identity."}}
	analysis.Matches = append(analysis.Matches, match)
}

func bridgeComponentLine(supp *manifestBridgeSupplements, ctx *FileDetectContext, name string) int {
	if component := supp.componentByName(name); component != nil {
		return bridgeLine(ctx, component.offset)
	}
	return 1
}

// bridgeDecodeManifest parses the manifest content through the same axml
// entry points manifestaudit.LoadManifest uses, so APK-path (binary AXML)
// and extracted-directory-path (plaintext) scans share one model.
func bridgeDecodeManifest(content []byte) (*axml.Manifest, error) {
	if len(content) == 0 {
		return nil, fmt.Errorf("empty manifest")
	}
	if axml.IsBinaryXML(content) {
		return axml.Decode(content)
	}
	return axml.DecodePlainXML(content)
}

// ── Supplementary structured walk ─────────────────────────────────────────────
//
// Collects element offsets (for line anchoring) plus the two attribute facts
// the axml component model drops. Best-effort: any parse problem simply
// leaves the supplements empty and findings fall back to line 1.

type manifestBridgeComponent struct {
	kind                 string // "activity" | "service" | "receiver" | "provider"
	name                 string
	offset               int
	hasReadPermission    bool
	hasWritePermission   bool
	taskAffinityDeclared bool
	taskAffinityEmpty    bool
	allowTaskReparenting bool
}

type manifestBridgeData struct {
	scheme        string
	componentName string
	offset        int
}

type manifestBridgeSupplements struct {
	applicationOffset int
	hasApplication    bool
	components        []manifestBridgeComponent
	data              []manifestBridgeData
	permissionOffsets map[string]int
}

func isBridgeComponentTag(tag string) bool {
	switch tag {
	case "activity", "service", "receiver", "provider":
		return true
	}
	return false
}

// bridgeAttr returns the value of the attribute with the given local name
// (namespace prefix stripped) and whether it is present at all.
func bridgeAttr(attrs []xml.Attr, local string) (string, bool) {
	for _, a := range attrs {
		if a.Name.Local == local {
			return a.Value, true
		}
	}
	return "", false
}

func bridgeCollectSupplements(content []byte) *manifestBridgeSupplements {
	s := &manifestBridgeSupplements{applicationOffset: -1}
	dec := xml.NewDecoder(bytes.NewReader(content))
	var openComponents []int // stack of indices into s.components
	for {
		off := dec.InputOffset()
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch el := tok.(type) {
		case xml.StartElement:
			tag := el.Name.Local
			switch {
			case tag == "uses-permission" || tag == "uses-permission-sdk-23":
				if name, ok := bridgeAttr(el.Attr, "name"); ok {
					if s.permissionOffsets == nil {
						s.permissionOffsets = make(map[string]int)
					}
					if _, exists := s.permissionOffsets[name]; !exists {
						start := int(off)
						if delta := bytes.IndexByte(content[start:], '<'); delta >= 0 {
							start += delta
						}
						s.permissionOffsets[name] = start
					}
				}
			case tag == "application":
				if !s.hasApplication {
					s.hasApplication = true
					s.applicationOffset = int(off)
				}
			case isBridgeComponentTag(tag):
				comp := manifestBridgeComponent{kind: tag, offset: int(off)}
				comp.name, _ = bridgeAttr(el.Attr, "name")
				_, comp.hasReadPermission = bridgeAttr(el.Attr, "readPermission")
				_, comp.hasWritePermission = bridgeAttr(el.Attr, "writePermission")
				if aff, ok := bridgeAttr(el.Attr, "taskAffinity"); ok {
					comp.taskAffinityDeclared = true
					comp.taskAffinityEmpty = strings.TrimSpace(aff) == ""
				}
				if rp, ok := bridgeAttr(el.Attr, "allowTaskReparenting"); ok {
					comp.allowTaskReparenting = strings.EqualFold(rp, "true")
				}
				s.components = append(s.components, comp)
				openComponents = append(openComponents, len(s.components)-1)
			case tag == "data":
				if scheme, ok := bridgeAttr(el.Attr, "scheme"); ok && scheme != "" {
					owner := ""
					if len(openComponents) > 0 {
						owner = s.components[openComponents[len(openComponents)-1]].name
					}
					s.data = append(s.data, manifestBridgeData{scheme: scheme, componentName: owner, offset: int(off)})
				}
			}
		case xml.EndElement:
			if isBridgeComponentTag(el.Name.Local) && len(openComponents) > 0 {
				idx := openComponents[len(openComponents)-1]
				if s.components[idx].kind == el.Name.Local {
					openComponents = openComponents[:len(openComponents)-1]
				}
			}
		}
	}
	return s
}

func (s *manifestBridgeSupplements) componentByName(name string) *manifestBridgeComponent {
	for i := range s.components {
		if s.components[i].name == name {
			return &s.components[i]
		}
	}
	return nil
}

// bridgeLine converts a byte offset recorded by the supplement walk into a
// 1-based line number, falling back to 1 when no offset is available.
func bridgeLine(ctx *FileDetectContext, offset int) int {
	if offset < 0 {
		return 1
	}
	line := lineAt(ctx.LineOffsets, offset)
	if line <= 0 {
		return 1
	}
	return line
}

func (s *manifestBridgeSupplements) componentLine(ctx *FileDetectContext, name string) int {
	if comp := s.componentByName(name); comp != nil {
		return bridgeLine(ctx, comp.offset)
	}
	return 1
}

func (s *manifestBridgeSupplements) applicationLine(ctx *FileDetectContext) int {
	if s.hasApplication {
		return bridgeLine(ctx, s.applicationOffset)
	}
	return 1
}

// dataLine locates the first <data android:scheme="…"> element for anchoring
// deep-link findings; falls back to the owning component's line.
func (s *manifestBridgeSupplements) dataLine(ctx *FileDetectContext, scheme, componentName string) int {
	for _, d := range s.data {
		if d.componentName == componentName && d.scheme == scheme {
			return bridgeLine(ctx, d.offset)
		}
	}
	return s.componentLine(ctx, componentName)
}

// ── Application-level flags ───────────────────────────────────────────────────

func (d *VulnManifestDetector) bridgeApplicationFlags(report *manifestaudit.Report, supp *manifestBridgeSupplements, ctx *FileDetectContext, analysis *types.FileAnalysis) {
	line := supp.applicationLine(ctx)
	policy := report.ApplicationPolicy

	// Cleartext: the byte scanner matched the literal attribute; the bridge
	// requires the attribute to be declared true AND still effective (a
	// networkSecurityConfig reference defers the decision to that policy
	// file, so the finding is withheld instead of asserted).
	if policy.Cleartext.Declared && policy.Cleartext.Known && policy.Cleartext.Value {
		analysis.Matches = append(analysis.Matches, newMatch(
			types.CategoryCleartextTraffic, analysis.Path,
			line,
			"android:usesCleartextTraffic=\"true\" — allows unencrypted HTTP on Android 9+",
			`usesCleartextTraffic="true"`,
			true,
		))
	}

	// Backup: only an explicit allowBackup="true" declaration is flagged —
	// the platform default (absent attribute) stays out of the pipeline
	// channel, matching the retired scanner's semantics.
	if policy.AllowBackup.Declared && policy.AllowBackup.Value {
		m := newMatch(
			types.CategoryInsecureBackup, analysis.Path,
			line,
			"android:allowBackup=\"true\" — application backup is enabled; extraction depends on Android version and backup rules",
			`allowBackup="true"`,
			false,
		)
		m.Severity = types.SeverityInfo
		m.Metadata = map[string]string{"finding_kind": "inventory", "rule_id": "manifest.backup_enabled", "title": "Application backup enabled"}
		m.Explanation = &finding.Explanation{Status: "observation", Summary: "The manifest enables application backup.",
			Limitations: []string{"This declaration does not prove extraction of private data. Device Android version, target SDK, backup exclusions, dataExtractionRules and user authorization determine actual exposure."},
			NextChecks:  []string{"Inspect the effective backup rules and sensitive data stored in included locations."}}
		analysis.Matches = append(analysis.Matches, m)
	}
}

// ── Privileged declared permissions ─────────────────────────────────────────

var bridgePrivilegedPermissions = []string{
	"android.permission.DUMP",
	"android.permission.READ_LOGS",
	"android.permission.WRITE_SECURE_SETTINGS",
	"android.permission.MOUNT_UNMOUNT_FILESYSTEMS",
	"android.permission.INSTALL_PACKAGES",
	"android.permission.DELETE_PACKAGES",
	"android.permission.SET_ACTIVITY_WATCHER",
	"android.permission.REAL_GET_TASKS",
	"android.permission.INTERACT_ACROSS_USERS",
	"android.permission.INTERACT_ACROSS_USERS_FULL",
	"android.permission.INTERNAL_SYSTEM_WINDOW",
	"android.permission.ACCESS_SUPERUSER",
	"android.permission.WRITE_DREAM_STATE",
}

func (d *VulnManifestDetector) bridgePermissionFlags(manifest *axml.Manifest, supp *manifestBridgeSupplements, ctx *FileDetectContext, analysis *types.FileAnalysis) {
	declared := make(map[string]struct{}, len(manifest.Permissions)+len(manifest.OptionalPerms))
	for _, perm := range manifest.Permissions {
		declared[perm] = struct{}{}
	}
	for _, perm := range manifest.OptionalPerms {
		declared[perm] = struct{}{}
	}
	if len(declared) == 0 {
		return
	}
	for _, pp := range bridgePrivilegedPermissions {
		if _, ok := declared[pp]; !ok {
			continue
		}
		m := newMatch(
			types.CategoryPrivilegedPermission, analysis.Path,
			bridgePermissionLine(supp, ctx, pp),
			fmt.Sprintf("Declares privileged/signature permission %q — not grantable to ordinary apps; unusual for a store build", pp),
			pp,
			false,
		)
		m.Severity = types.SeverityLow
		analysis.Matches = append(analysis.Matches, m)
	}
	// Runtime/dangerous permissions (e.g. READ_PHONE_STATE) are inventoried
	// once by ManifestInfoDetector. They are not signature/privileged
	// permissions and must not be duplicated at the <application> line.
}

func bridgePermissionLine(supp *manifestBridgeSupplements, ctx *FileDetectContext, permission string) int {
	if offset, ok := supp.permissionOffsets[permission]; ok {
		return bridgeLine(ctx, offset)
	}
	return 1
}

// ── Exported components ───────────────────────────────────────────────────────

// bridgeIsLauncherExempt reproduces the launcher-activity exemption: the
// MAIN/LAUNCHER entry point must be reachable for the app to start.
func bridgeIsLauncherExempt(ec manifestaudit.ExportedComponent) bool {
	hasMain := false
	hasLauncher := false
	for _, a := range ec.IntentActions {
		if a == "android.intent.action.MAIN" {
			hasMain = true
			break
		}
	}
	for _, c := range ec.IntentCategories {
		if c == "android.intent.category.LAUNCHER" {
			hasLauncher = true
			break
		}
	}
	return hasMain && hasLauncher
}

// bridgeProtectedBroadcastContext recognises common platform broadcasts. These
// filters describe the intended lifecycle, not a proof that arbitrary apps can
// deliver that broadcast or exercise a sensitive handler.
func bridgeProtectedBroadcastContext(ec manifestaudit.ExportedComponent) bool {
	if ec.Kind != manifestaudit.KindReceiver || len(ec.IntentActions) == 0 {
		return false
	}
	for _, action := range ec.IntentActions {
		switch action {
		case "android.intent.action.BOOT_COMPLETED", "android.intent.action.LOCKED_BOOT_COMPLETED",
			"android.provider.Telephony.SMS_RECEIVED", "android.provider.Telephony.SMS_DELIVER",
			"android.provider.Telephony.WAP_PUSH_RECEIVED", "android.provider.Telephony.WAP_PUSH_DELIVER",
			"android.intent.action.PACKAGE_ADDED", "android.intent.action.PACKAGE_REMOVED",
			"android.intent.action.PACKAGE_REPLACED", "android.intent.action.MY_PACKAGE_REPLACED":
		default:
			return false
		}
	}
	return true
}

func (d *VulnManifestDetector) bridgeExportedComponents(report *manifestaudit.Report, supp *manifestBridgeSupplements, ctx *FileDetectContext, analysis *types.FileAnalysis) {
	effectiveTarget := report.ApplicationPolicy.TargetSDK
	seen := make(map[string]bool)
	for _, ec := range report.ExportedComponents {
		if !ec.ExportedEffective {
			continue
		}
		key := string(ec.Kind) + "\x00" + ec.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		launcher := bridgeIsLauncherExempt(ec)
		comp := supp.componentByName(ec.Name)
		permissionGate := ec.Permission != "" || ec.ReadPermission != "" || ec.WritePermission != "" ||
			(comp != nil && (comp.hasReadPermission || comp.hasWritePermission))
		tagName := string(ec.Kind)
		line := supp.componentLine(ctx, ec.Name)

		if ec.Kind != manifestaudit.KindProvider && ec.ExportedDeclared == nil && ec.HasIntentFilter && effectiveTarget >= 31 {
			m := newMatch(types.CategoryExportedComponent, analysis.Path, line,
				fmt.Sprintf("<%s> %s declares an intent-filter without android:exported — targetSdkVersion >= 31 rejects such manifests at install time; the export must be declared explicitly", tagName, ec.Name),
				fmt.Sprintf("missing android:exported on %s (targetSdk %d)", tagName, effectiveTarget), false)
			m.Severity, m.Confidence = types.SeverityMedium, "high"
			m.Metadata["finding_kind"] = "hardening"
			analysis.Matches = append(analysis.Matches, m)
			continue
		}

		basis := "explicit android:exported=true"
		if ec.ExportedDeclared == nil {
			basis = "implicit export through an intent filter"
			if ec.Kind == manifestaudit.KindProvider && !ec.HasIntentFilter {
				basis = "provider platform default on targetSdk < 17"
			}
		}
		summary := fmt.Sprintf("<%s> %s: %s", tagName, ec.Name, basis)
		category := types.CategoryExportedComponent
		if launcher {
			category = types.CategoryManifestInfo
			summary += "; MAIN/LAUNCHER entry point"
		}
		if permissionGate {
			category = types.CategoryManifestInfo
			summary += "; manifest permission gate declared"
		}
		if bridgeProtectedBroadcastContext(ec) {
			summary += "; platform broadcast filter (sender and delivery restrictions apply)"
		}
		m := newMatch(category, analysis.Path, line, summary, ec.Name, false)
		m.Score, m.Severity, m.Confidence = 0, types.SeverityInfo, "high"
		m.Metadata["title"] = "Exported component declaration"
		m.Metadata["finding_kind"] = "inventory"
		m.Metadata["component_kind"], m.Metadata["component_name"] = tagName, ec.Name
		m.Metadata["export_basis"] = basis
		m.EvidenceType = "manifest_component"
		m.Explanation = &finding.Explanation{Status: "observation", Summary: summary,
			Limitations: []string{"Export alone does not establish a vulnerable handler. Caller permissions, protected broadcasts, platform restrictions and validation inside the component affect reachability and impact."},
			NextChecks:  []string{"Review reachable handlers and caller-controlled input before concluding exploitability or malicious behavior."}}
		analysis.Matches = append(analysis.Matches, m)
	}
}

// ── StrandHogg / task hijacking ───────────────────────────────────────────────

func (d *VulnManifestDetector) bridgeStrandHogg(report *manifestaudit.Report, supp *manifestBridgeSupplements, ctx *FileDetectContext, analysis *types.FileAnalysis) {
	emitted := make(map[string]bool, 2)

	// Classic StrandHogg shape (CVE-2020-0096): an activity declares an
	// EMPTY taskAffinity together with allowTaskReparenting="true". The axml
	// component model cannot distinguish a declared-empty affinity from an
	// absent one, and allowTaskReparenting is not modeled at all, so this
	// specific pair is recovered from the structured XML walk.
	for i := range supp.components {
		comp := &supp.components[i]
		if !comp.taskAffinityDeclared || !comp.taskAffinityEmpty || !comp.allowTaskReparenting {
			continue
		}
		label := comp.name
		if label == "" {
			label = "<" + comp.kind + ">"
		}
		analysis.Matches = append(analysis.Matches, newMatch(
			types.CategoryStrandHogg, analysis.Path,
			bridgeLine(ctx, comp.offset),
			"StrandHogg: taskAffinity=\"\" + allowTaskReparenting=\"true\" — activity can be hijacked",
			`taskAffinity="" + allowTaskReparenting="true"`,
			true,
		))
		emitted[comp.name] = true
	}

	// Broader task-hijack configurations detected by manifestaudit on the
	// binary attributes (custom non-package taskAffinity, singleTask/
	// singleInstance on legacy targets).
	for _, issue := range report.Issues {
		if issue.ID != "APK-TASK-001" || emitted[issue.Component] {
			continue
		}
		m := newMatch(
			types.CategoryStrandHogg, analysis.Path,
			supp.componentLine(ctx, issue.Component),
			issue.Description,
			"task-hijack configuration ("+issue.Reference+")",
			issue.Severity == manifestaudit.SevMedium ||
				issue.Severity == manifestaudit.SevHigh ||
				issue.Severity == manifestaudit.SevCritical,
		)
		switch issue.Severity {
		case manifestaudit.SevCritical, manifestaudit.SevHigh:
			m.Severity = types.SeverityHigh
		case manifestaudit.SevMedium:
			m.Severity = types.SeverityMedium
		default:
			m.Severity = types.SeverityLow
		}
		analysis.Matches = append(analysis.Matches, m)
	}
}

// ── Hostless custom-scheme deep links ────────────────────────────────────────
//
// Custom-scheme deep links without android:host are hijackable: any app can
// register the same scheme and intercept the URI. http/https app links are
// exempt — without a host they are merely broad, and verified app links gate
// them on domain ownership (audit B8).

// Standard Android intent schemes are designed for sharing and are not app-specific deep links.
// "package" additionally never carries a host by spec: it is the selector of
// the system PACKAGE_ADDED/REMOVED broadcasts on <receiver> filters.
func isCommonIntentScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "", "http", "https", "content", "file", "mailto", "tel", "sms", "smsto", "mms", "mmsto", "geo", "package":
		return true
	}
	return false
}

func (d *VulnManifestDetector) bridgeHostlessDeepLinks(report *manifestaudit.Report, supp *manifestBridgeSupplements, ctx *FileDetectContext, analysis *types.FileAnalysis) {
	seen := make(map[string]bool, 4)
	for _, ec := range report.ExportedComponents {
		// Hijackable deep links are user-openable entry points: the rule
		// describes an attacker-registered scheme stealing a browsing click,
		// which is an <activity> concern. A receiver or service that matches
		// a custom scheme is reachable by any app anyway (it is exported),
		// so "interception" adds no new capability there.
		if ec.Kind != manifestaudit.KindActivity {
			continue
		}
		for _, dl := range ec.DeepLinks {
			if isCommonIntentScheme(dl.Scheme) {
				continue
			}
			if dl.Host != "" {
				continue
			}
			key := ec.Name + "\x00" + dl.Scheme
			if seen[key] {
				continue
			}
			seen[key] = true
			m := newMatch(
				types.CategoryDeepLinkVuln, analysis.Path,
				supp.dataLine(ctx, dl.Scheme, ec.Name),
				fmt.Sprintf("Deep link scheme %q declared without android:host — any app can register the same scheme and intercept these URIs (CWE-939)", dl.Scheme),
				`<data android:scheme="`+dl.Scheme+`"> without android:host`,
				false,
			)
			m.Confidence = "high"
			analysis.Matches = append(analysis.Matches, m)
		}
	}
}

// ── Unverified http(s) App Links (manifestaudit APK-DEEPLINK-001) ────────────
//
// manifestaudit flags browsable VIEW activities whose http(s) deep links are
// not protected by App Link verification (android:autoVerify="true" +
// assetlinks.json). This check exists ONLY in the binary-AXML audit — the
// retired byte scanner exempted http/https entirely. Wiring it into the
// pipeline keeps one manifest code path for every report channel.

func (d *VulnManifestDetector) bridgeUnverifiedAppLinks(report *manifestaudit.Report, supp *manifestBridgeSupplements, ctx *FileDetectContext, analysis *types.FileAnalysis) {
	for _, issue := range report.Issues {
		if issue.ID != "APK-DEEPLINK-001" {
			continue
		}
		m := newMatch(
			types.CategoryDeepLinkVuln, analysis.Path,
			supp.componentLine(ctx, issue.Component),
			issue.Description,
			"unverified http(s) deep link (no android:autoVerify / assetlinks.json)",
			false,
		)
		m.Confidence = "high"
		m.Severity = types.SeverityMedium
		analysis.Matches = append(analysis.Matches, m)
	}
}
