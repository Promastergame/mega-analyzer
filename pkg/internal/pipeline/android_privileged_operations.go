package pipeline

import (
	"slices"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Correlate executable app code within the installed APK. Quiet helpers in the
// scan index must participate too; publish only the files cited by a finding.
func (p *Pipeline) privilegedOperationFindings() []finding.Finding {
	view := types.AnalysisResult{
		TargetDir:    p.result.TargetDir,
		AppPackage:   p.result.AppPackage,
		CodeRecovery: p.result.CodeRecovery,
		Files:        make(map[string]*types.FileAnalysis, len(p.result.Files)+len(p.androidCodeIndex)),
	}
	for path, file := range p.androidCodeIndex {
		view.Files[path] = file
	}
	for path, file := range p.result.Files {
		view.Files[path] = file
	}
	items := androidPrivilegedOperationFindings(&view)
	for _, item := range items {
		for _, loc := range item.Locations {
			if file := view.Files[loc.File]; file != nil {
				p.result.Files[loc.File] = file
			}
		}
	}
	return items
}

func privilegedOperationFinding(rule, title, description, severity string, kind finding.Kind, evidence []bankingWitness) finding.Finding {
	item := finding.FromLegacy(finding.LegacyInput{RuleID: rule, Detector: "android_privileged_operations", Kind: kind,
		Category: string(types.CategoryMalware), Title: title, Description: description, Severity: severity,
		Confidence: .9, EvidenceType: "static_capability_correlation", Evidence: evidence[0].value, Location: evidence[0].location})
	for _, witness := range evidence[1:] {
		item.Evidence = append(item.Evidence, finding.NewEvidence("static_capability_correlation", "Supporting call, command or declaration", witness.value, witness.location))
		if !slices.Contains(item.Locations, witness.location) {
			item.Locations = append(item.Locations, witness.location)
		}
	}
	item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
		Limitations: []string{"Static code establishes a capability, not successful execution, root access, platform permission grants or remote control. A call path does not prove argument-level data flow."}}
	return item
}

func privilegedNodeWitness(node *bankingMethodNode, line int, value string) bankingWitness {
	return bankingWitness{finding.Location{File: node.path, Class: node.class.Name, Method: node.method.Name, Line: line}, value}
}

// A su/root-related method name or a root-detection string is insufficient.
// Require a literal command reaching an actual process execution argument.
func privilegedRootExecution(node *bankingMethodNode, call types.Invoke) bool {
	if serviceClassDescriptor(call.Class) != "java/lang/Runtime" || call.Method != "exec" || !strings.HasPrefix(call.Params, "Ljava/lang/String;") {
		return false
	}
	call.Registers = bankingCallRegisters(call)
	value, ok := controlStringArgument(*node.method, call, 1)
	if !ok {
		return false
	}
	fields := strings.Fields(value)
	if len(fields) == 0 || (fields[0] != "su" && fields[0] != "/system/bin/su" && fields[0] != "/system/xbin/su" && fields[0] != "/sbin/su") {
		return false
	}
	if len(fields) > 2 && fields[1] == "-c" {
		return !privilegedProbeCommand(strings.Join(fields[2:], " "))
	}
	// exec("su") followed only by waitFor/exitValue can be a root check.
	// Interactive execution additionally needs a process input stream and a
	// command write in the same method; mere isDeviceRooted code cannot donate it.
	stream, write := false, false
	for _, next := range node.method.Invokes {
		if next.Line <= call.Line {
			continue
		}
		class := serviceClassDescriptor(next.Class)
		stream = stream || class == "java/lang/Process" && next.Method == "getOutputStream"
		if stream && class == "java/io/DataOutputStream" && next.Method == "writeBytes" {
			next.Registers = bankingCallRegisters(next)
			command, known := controlStringArgument(*node.method, next, 1)
			write = write || !known || !privilegedProbeCommand(command)
		}
	}
	return write
}

func privilegedProbeCommand(value string) bool {
	// controlStringArgument retains smali escapes. Normalize a terminal \n
	// before classifying diagnostic-only writes such as "exit\n".
	if decoded, err := strconv.Unquote("\"" + value + "\""); err == nil {
		value = decoded
	}
	value = strings.Trim(strings.TrimSpace(value), "\"'")
	switch value {
	case "", "exit", "id", "whoami", "which su", "command -v su", "type su":
		return true
	}
	return strings.HasPrefix(value, "echo ") && !strings.ContainsAny(value, ";|&><\n\r")
}

func privilegedSystemMutation(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	settingsWrite := strings.HasPrefix(value, "settings put ") || strings.HasPrefix(value, "settings delete ")
	return settingsWrite && (strings.Contains(value, "screensaver") || strings.Contains(value, "dream")) ||
		strings.Contains(value, "mount ") && strings.Contains(value, "remount") && strings.Contains(value, "/system")
}

func androidPrivilegedOperationFindings(result *types.AnalysisResult) []finding.Finding {
	manifest := retainedAPKManifest(result)
	if manifest == nil {
		return nil
	}
	permissions := map[string]bankingWitness{}
	for _, name := range manifest.Permissions {
		location := finding.Location{File: "AndroidManifest.xml", Line: 1}
		if ev, ok := declaredAPKPermission(result, name); ok {
			location = ev.Location
		}
		permissions[strings.TrimPrefix(name, "android.permission.")] = bankingWitness{location, name}
	}
	methods := bankingOuterMethods(result)
	keys := make([]string, 0, len(methods))
	for key := range methods {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	out := androidHiddenPrivilegedAPIFindings(result, methods, permissions)
	out = append(out, androidAppWorkerFindings(result, methods, manifest)...)
	var rootEvidence []bankingWitness
	// Only methods containing an operation are roots for this bounded walk.
	// Unrelated app methods and SDK dispatch cannot donate a root capability.
	type installerGroup struct{ sessions, commits, roots, config []bankingWitness }
	installers := map[string]*installerGroup{}
	for _, key := range keys {
		node := methods[key]
		family := strings.SplitN(serviceClassDescriptor(node.class.Name), "$", 2)[0]
		group := installers[family]
		if group == nil {
			group = &installerGroup{}
			installers[family] = group
		}
		var mutations []bankingWitness
		for _, literal := range node.method.StringConsts {
			if privilegedSystemMutation(literal.Value) {
				mutations = append(mutations, privilegedNodeWitness(node, literal.Line, literal.Value))
			}
			if strings.HasPrefix(literal.Value, "http://") || strings.HasPrefix(literal.Value, "https://") {
				group.config = append(group.config, privilegedNodeWitness(node, literal.Line, literal.Value))
			}
		}
		for _, call := range node.method.Invokes {
			class := serviceClassDescriptor(call.Class)
			if class == "android/content/pm/PackageInstaller" && call.Method == "createSession" {
				group.sessions = append(group.sessions, privilegedNodeWitness(node, call.Line, call.FullSignature()))
			}
			if class == "android/content/pm/PackageInstaller$Session" && call.Method == "commit" {
				group.commits = append(group.commits, privilegedNodeWitness(node, call.Line, call.FullSignature()))
			}
			if privilegedRootExecution(node, call) {
				witness := privilegedNodeWitness(node, call.Line, "su process execution: "+call.Raw)
				group.roots = append(group.roots, witness)
				rootEvidence = append(rootEvidence, witness)
			}
		}
		if len(mutations) == 0 {
			continue
		}
		rootPath := bankingWalkWitnesses(node, methods, privilegedRootExecution)
		if len(rootPath) == 0 {
			continue
		}
		// Connect the system-changing method back to a declared service's
		// lifecycle. A similarly named unused helper is not startup persistence.
		for _, service := range manifest.Services {
			if service.Enabled != nil && !*service.Enabled {
				continue
			}
			serviceClass := service.Name
			if strings.HasPrefix(serviceClass, ".") {
				serviceClass = manifest.Package + serviceClass
			} else if !strings.Contains(serviceClass, ".") {
				serviceClass = manifest.Package + "." + serviceClass
			}
			entry := methods["L"+serviceClassDescriptor(serviceClass)+";->onCreate()V"]
			if entry == nil {
				continue
			}
			path := bankingWalkWitnesses(entry, methods, func(_ *bankingMethodNode, call types.Invoke) bool {
				return bankingInvokeTargetSignature(call) == key
			})
			if len(path) == 0 && entry != node {
				continue
			}
			evidence := append(path, mutations...)
			evidence = append(evidence, rootPath...)
			out = append(out, privilegedOperationFinding("android.persistence.root_system_configuration", "Service startup reaches root-backed system configuration", "A declared service's onCreate has a bounded app call chain to system screensaver/dream settings changes or a system remount, and that method reaches literal su execution. This exposes root-backed system persistence/configuration capability; command argument flow and successful modification require verification.", "high", finding.KindMalware, evidence))
			break
		}
	}
	families := make([]string, 0, len(installers))
	for family := range installers {
		families = append(families, family)
	}
	slices.Sort(families)
	for _, family := range families {
		group := installers[family]
		install, hasInstall := permissions["INSTALL_PACKAGES"]
		remove, hasDelete := permissions["DELETE_PACKAGES"]
		if len(group.sessions) == 0 || len(group.commits) == 0 || !hasInstall || !hasDelete {
			continue
		}
		// Root execution can be in an exact-called shell helper outside the
		// installer class. Inner installer tasks share their outer ownership.
		if len(group.roots) == 0 {
			for _, key := range keys {
				if strings.SplitN(serviceClassDescriptor(methods[key].class.Name), "$", 2)[0] != family {
					continue
				}
				if path := bankingWalkWitnesses(methods[key], methods, privilegedRootExecution); len(path) > 0 {
					group.roots = path
					break
				}
			}
		}
		if len(group.roots) == 0 {
			continue
		}
		evidence := append(slices.Clone(group.sessions), group.commits...)
		evidence = append(evidence, group.roots...)
		evidence = append(evidence, install, remove)
		evidence = append(evidence, group.config...)
		out = append(out, privilegedOperationFinding("android.installation.privileged_silent_updater", "Root-backed privileged package installation capability", "The same app installer class and its nested tasks create and commit PackageInstaller sessions and execute commands through su, while the manifest requests INSTALL_PACKAGES and DELETE_PACKAGES. This is a high-risk unattended installation capability with requested removal privileges. Endpoint literals, when present, identify configuration context; static co-presence does not prove an APK download-to-install flow, successful silent installation or package removal.", "high", finding.KindMalware, evidence))
	}
	var privileged []bankingWitness
	for _, name := range []string{"INSTALL_PACKAGES", "DELETE_PACKAGES", "WRITE_SECURE_SETTINGS", "SET_ACTIVITY_WATCHER", "REAL_GET_TASKS", "INTERACT_ACROSS_USERS", "INTERACT_ACROSS_USERS_FULL", "INTERNAL_SYSTEM_WINDOW", "ACCESS_SUPERUSER", "WRITE_DREAM_STATE"} {
		if witness, ok := permissions[name]; ok {
			privileged = append(privileged, witness)
		}
	}
	if len(privileged) >= 3 {
		item := privilegedOperationFinding("android.permissions.privileged_system_control", "Broad privileged system-control permission requests", "The manifest requests multiple privileged package-management, secure-settings, cross-user, task-monitoring, system-window or dream-state permissions. These requests warrant review of platform signing and system-app deployment; declarations alone do not establish grants or an exploit.", "medium", finding.KindVulnerability, privileged)
		item.Category = string(types.CategoryPrivilegedPermission)
		out = append(out, item)
	}
	if !bankingManifestHasLauncher(manifest) && len(rootEvidence) > 0 {
		install, hasInstall := permissions["INSTALL_PACKAGES"]
		overlay, hasOverlay := permissions["SYSTEM_ALERT_WINDOW"]
		var transparent []bankingWitness
		for _, activity := range manifest.Activities {
			if strings.Contains(strings.ToLower(activity.Name), "transparent") && (activity.Enabled == nil || *activity.Enabled) {
				transparent = append(transparent, bankingWitness{finding.Location{File: "AndroidManifest.xml", Line: 1}, "Transparent activity: " + activity.Name})
			}
		}
		if hasInstall && hasOverlay && len(transparent) > 0 {
			evidence := append(slices.Clone(rootEvidence), install, overlay)
			evidence = append(evidence, transparent...)
			evidence = append(evidence, bankingWitness{finding.Location{File: "AndroidManifest.xml", Line: 1}, "No MAIN/LAUNCHER or MAIN/LEANBACK_LAUNCHER activity"})
			out = append(out, privilegedOperationFinding("android.evasion.hidden_launcher_sensitive_background", "No launcher entry with privileged background capabilities (T1628.001)", "The app has no launcher entry and combines literal su execution, privileged package installation, overlay permission and a transparent activity. This can conceal privileged background operations from normal launcher access; runtime root and overlay grants remain unverified.", "high", finding.KindMalware, evidence))
		}
	}
	return out
}
