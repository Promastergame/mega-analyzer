package pipeline

import (
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// A locker may re-enter a fullscreen Activity instead of adding a WindowManager
// overlay. Require a concrete singleInstance target, overlay-grant checks,
// keyguard checks, a foreground launch, persistence and a system-dialog callback
// invoking that same implementation/interface method. No class names are used.
func (p *Pipeline) detectOfflineActivityReentry() {
	manifest := retainedAPKManifest(p.result)
	if manifest == nil {
		return
	}
	perms := make(map[string]bool)
	for _, perm := range manifest.Permissions {
		perms[perm] = true
	}
	if !perms["android.permission.SYSTEM_ALERT_WINDOW"] || !perms["android.permission.FOREGROUND_SERVICE"] || !perms["android.permission.WAKE_LOCK"] {
		return
	}
	targets := make(map[string]bool)
	for _, activity := range manifest.Activities {
		if activity.Enabled != nil && !*activity.Enabled {
			continue
		}
		if activity.LaunchMode == "singleInstance" || activity.LaunchMode == "3" {
			targets[serviceClassDescriptor(activity.Name)] = true
		}
	}
	if len(targets) == 0 {
		return
	}
	files := p.androidCodeIndex
	if len(files) == 0 {
		files = p.result.Files
	}
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		file := files[path]
		if file == nil || file.IsLibrary || file.SmaliClass == nil {
			continue
		}
		class := file.SmaliClass
		target, targetLine := explicitSingleInstanceIntentTarget(class, targets)
		if target == "" {
			continue
		}
		for _, method := range class.Methods {
			overlay, keyguard, interactive, launch := false, false, false, 0
			for _, call := range method.Invokes {
				owner := serviceClassDescriptor(call.Class)
				overlay = overlay || (owner == "android/provider/Settings" && call.Method == "canDrawOverlays")
				keyguard = keyguard || (owner == "android/app/KeyguardManager" && call.Method == "isKeyguardLocked")
				interactive = interactive || (owner == "android/os/PowerManager" && call.Method == "isInteractive")
				if (owner == "android/content/Context" || owner == "android/app/Activity") && call.Method == "startActivity" {
					launch = call.Line
				}
			}
			if !overlay || !keyguard || !interactive || launch == 0 {
				continue
			}
			owners := map[string]bool{serviceClassDescriptor(class.Name): true}
			for _, iface := range class.Interfaces {
				owners[serviceClassDescriptor(iface)] = true
			}
			var callback *types.FileAnalysis
			var callbackLine int
			for _, candidatePath := range paths {
				candidate := files[candidatePath]
				if candidate == nil || candidate.IsLibrary || candidate.SmaliClass == nil {
					continue
				}
				for _, handler := range candidate.SmaliClass.Methods {
					if handler.Name != "onReceive" {
						continue
					}
					systemDialog := false
					for _, literal := range handler.StringConsts {
						systemDialog = systemDialog || literal.Value == "android.intent.action.CLOSE_SYSTEM_DIALOGS"
					}
					if !systemDialog {
						continue
					}
					for _, call := range handler.Invokes {
						if owners[serviceClassDescriptor(call.Class)] && call.Method == method.Name && call.Params == method.Params {
							callback = candidate
							callbackLine = call.Line
							break
						}
					}
				}
				if callback != nil {
					break
				}
			}
			if callback == nil {
				continue
			}
			title := "Offline locker candidate: persistent foreground activity reentry"
			match := newMatch(types.CategoryMalware, file.Path, launch, title, "offline_activity_reentry", true)
			match.Severity = types.SeverityHigh
			match.Metadata = map[string]string{"rule_id": "android.offline_activity_reentry", "title": title, "detector": "android_locker_context", "finding_kind": "malware"}
			match.EvidenceType = "behavioral_context"
			match.Evidence = []finding.Evidence{
				{Type: "intent_target", Snippet: "Intent.setClass targets " + target, Location: finding.Location{File: file.Path, Line: targetLine}},
				{Type: "foreground_launch", Snippet: "Overlay/keyguard/interactive checks and startActivity in " + method.Name, Location: finding.Location{File: file.Path, Line: launch, Method: method.Name}},
				{Type: "system_dialog_callback", Snippet: "CLOSE_SYSTEM_DIALOGS receiver invokes the foreground-launch implementation/interface", Location: finding.Location{File: callback.Path, Line: callbackLine, Method: "onReceive"}},
				{Type: "rule_permission", Snippet: "SYSTEM_ALERT_WINDOW + FOREGROUND_SERVICE + WAKE_LOCK; singleInstance activity " + target, Location: finding.Location{File: "AndroidManifest.xml"}},
			}
			for _, candidatePath := range paths {
				candidate := files[candidatePath]
				if candidate != nil && candidate.SmaliClass != nil && serviceClassDescriptor(candidate.SmaliClass.Name) == target {
					match.Evidence = append(match.Evidence, finding.Evidence{Type: "blocking_activity", Snippet: "singleInstance activity targeted by the foreground-launch code", Location: finding.Location{File: candidate.Path}})
				}
			}
			match.Explanation = &finding.Explanation{Status: "confirmed_static", Summary: title,
				Limitations: []string{"Static code correlation; callback registration, effective grants, runtime screen blocking and a ransom demand are not proven.", "Intent construction and launch are co-located in the same implementation; the constructor field is not a full interprocedural value-flow proof.", "Legitimate kiosk software can intentionally implement similar behavior."},
				NextChecks:  []string{"Inspect the target layout, callback registration, foreground service and the runtime overlay grant."}}
			file.Matches = append(file.Matches, match)
			p.result.Files[file.Path] = file
			p.result.Files[callback.Path] = callback
		}
	}
}

// Accept only an immediate const-class for the actual setClass class argument.
// An unrelated class literal or an overwritten register cannot select a target.
func explicitSingleInstanceIntentTarget(class *types.SmaliClass, targets map[string]bool) (string, int) {
	for _, method := range class.Methods {
		for _, call := range method.Invokes {
			if serviceClassDescriptor(call.Class) != "android/content/Intent" || call.Method != "setClass" || len(call.Registers) != 3 {
				continue
			}
			offset := call.Line - method.LineStart
			if offset < 1 || offset > len(method.Body) {
				continue
			}
			for at := offset - 1; at >= 0; at-- {
				line := strings.TrimSpace(method.Body[at])
				if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ".line") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) != 3 || fields[0] != "const-class" || strings.TrimSuffix(fields[1], ",") != call.Registers[2] {
					break
				}
				target := serviceClassDescriptor(fields[2])
				if targets[target] {
					return target, call.Line
				}
				break
			}
		}
	}
	return "", 0
}
