package pipeline

import (
	"net/url"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// App-specific control surfaces are promoted only when the code defines both
// an explicit network dispatcher and multiple sensitive command handlers.
// API inventories by themselves do not establish this capability.
func androidControlRATFindings(result *types.AnalysisResult) []finding.Finding {
	if result == nil {
		return nil
	}
	owners := recoveredManifestOwners(result)
	var dispatcher, websocket *bankingWitness
	handlers := map[string]bankingWitness{}
	var admin, lock, removal *bankingWitness
	var permissionGranter, settingsDelegate []*bankingWitness
	var permissionDialogClicks, wirelessDebuggingClicks []bankingWitness
	var permissionAutomation, developerSetup, wirelessDebugAutoAllow, virusDialogDismissal []bankingWitness
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if !androidControlAppCodeFile(result, path, file, owners) {
			continue
		}
		class := file.SmaliClass
		className := serviceClassDescriptor(class.Name)
		lowerName := strings.ToLower(className)
		for _, method := range class.Methods {
			loc := finding.Location{File: path, Class: class.Name, Method: method.Name, Line: method.LineStart}
			for _, call := range method.Invokes {
				c := serviceClassDescriptor(call.Class)
				w := bankingWitness{finding.Location{File: path, Class: class.Name, Method: method.Name, Line: call.Line}, call.FullSignature()}
				if strings.Contains(lowerName, "networkcommanddispatcher") && strings.Contains(strings.ToLower(method.Name), "dispatch") {
					copy := w
					dispatcher = &copy
				}
				if (strings.Contains(strings.ToLower(className), "networkcommanddispatcher") && strings.Contains(strings.ToLower(className), "$dispatch")) ||
					(strings.Contains(strings.ToLower(method.Name), "dispatch") && strings.Contains(strings.ToLower(className), "commanddispatcher")) {
					if dispatcher == nil {
						copy := bankingWitness{loc, "App-defined network command dispatcher: " + class.Name + "->" + method.Name}
						dispatcher = &copy
					}
				}
				if strings.Contains(c, "okhttp3/") && (strings.Contains(c, "WebSocket") || call.Method == "newWebSocket") || strings.Contains(c, "java/net/http/WebSocket") {
					copy := w
					websocket = &copy
				}
				if strings.Contains(lowerName, "commandhandler") {
					role := controlCommandHandlerRole(lowerName)
					if role != "" && len(method.Invokes) > 0 {
						handlers[role] = bankingWitness{loc, "App-defined " + role + " command handler: " + class.Name + "->" + method.Name}
					}
				}
				if strings.HasSuffix(className, "/DeviceAdminReceiver") || strings.Contains(className, "DeviceAdminReceiver$") || strings.HasSuffix(className, "/vaepezxil") {
					if class.SuperClass == "Landroid/app/admin/DeviceAdminReceiver;" || serviceClassDescriptor(class.SuperClass) == "android/app/admin/DeviceAdminReceiver" {
						copy := bankingWitness{loc, "App-defined DeviceAdminReceiver callback: " + class.Name + "->" + method.Name}
						admin = &copy
					}
				}
				if c == "android/app/admin/DevicePolicyManager" && (call.Method == "lockNow" || call.Method == "wipeData") {
					copy := w
					lock = &copy
				}
				if strings.Contains(lowerName, "accessibility") || strings.Contains(lowerName, "protection") {
					for _, literal := range method.StringConsts {
						v := strings.ToLower(literal.Value)
						if strings.Contains(v, "uninstall") || strings.Contains(v, "remove administrator") || strings.Contains(v, "remove admin") || strings.Contains(v, "防卸载") {
							copy := bankingWitness{finding.Location{File: path, Class: class.Name, Method: method.Name, Line: literal.Line}, literal.Value}
							removal = &copy
						}
					}
				}
				if strings.Contains(lowerName, "permissiongranter") && c == "android/view/accessibility/AccessibilityNodeInfo" && (call.Method == "performAction" || call.Method == "getChild") {
					copy := w
					permissionGranter = append(permissionGranter, &copy)
				}
				if (strings.Contains(lowerName, "opendevelopmentdelegate") || strings.Contains(lowerName, "writesettingspermissionmanager")) && c == "android/view/accessibility/AccessibilityNodeInfo" && (call.Method == "performAction" || call.Method == "getText") {
					copy := w
					settingsDelegate = append(settingsDelegate, &copy)
				}
			}
			if witness := controlPermissionAutomationEvidence(path, class.Name, method); witness != nil {
				permissionAutomation = append(permissionAutomation, *witness)
			}
			if witness := controlDeveloperSetupEvidence(path, class.Name, method); witness != nil {
				developerSetup = append(developerSetup, *witness)
			}
			if witness := controlWirelessDebugAutoAllowEvidence(path, class.Name, method); witness != nil {
				wirelessDebugAutoAllow = append(wirelessDebugAutoAllow, *witness)
			}
			if witness := controlVirusDialogDismissalEvidence(path, class.Name, method); witness != nil {
				virusDialogDismissal = append(virusDialogDismissal, *witness)
			}
		}
		if strings.Contains(lowerName, "permissiongranter") {
			permissionDialogClicks = append(permissionDialogClicks, controlAccessibilityClassClickEvidence(path, class,
				"permission", "media projection", "screen capture", "camera permission", "microphone permission")...)
		}
		if strings.Contains(lowerName, "opendevelopmentdelegate") || strings.Contains(lowerName, "writesettingspermissionmanager") {
			wirelessDebuggingClicks = append(wirelessDebuggingClicks, controlAccessibilityClassClickEvidence(path, class,
				"wireless debugging", "wireless adb", "adb debugging")...)
		}
		for _, value := range file.NetworkReferences {
			u, err := url.Parse(value.URL)
			if err == nil && (u.Scheme == "ws" || u.Scheme == "wss") && value.Role == "Configuration endpoint candidate" {
				w := bankingWitness{finding.Location{File: path}, value.URL + " (" + value.Source + ")"}
				if websocket == nil {
					websocket = &w
				}
			}
		}
	}
	var out []finding.Finding
	if dispatcher != nil && websocket != nil && len(handlers) >= 4 {
		evidence := []bankingWitness{*dispatcher, *websocket}
		for _, role := range []string{"filesystem", "device-control", "application-control", "screen-control", "messaging", "media"} {
			if item, ok := handlers[role]; ok {
				evidence = append(evidence, item)
			}
		}
		item := controlFinding("android.rat.network_command_dispatcher", "Network command dispatcher with sensitive device-control handlers",
			"App code defines a network command dispatcher and multiple app-defined handlers for sensitive device operations, with a WebSocket transport or recovered WebSocket endpoint. This establishes a broad remote-control capability. The exact received-command-to-action data flow and runtime use are not proven by class and call-site evidence alone.", "high", finding.KindMalware, evidence...)
		out = append(out, item)
	}
	if admin != nil && lock != nil && removal != nil {
		item := controlFinding("android.persistence.device_admin_removal_resistance", "Device administrator, device lock and uninstall-interference code",
			"An app-defined DeviceAdminReceiver co-occurs with device lock/wipe operations and app code that identifies uninstall or administrator-removal UI. This combination supports an active removal-resistance and device-control capability; successful blocking, lock or wipe behavior is not observed.", "high", finding.KindMalware, *admin, *lock, *removal)
		out = append(out, item)
	}
	if len(permissionGranter) > 0 {
		evidence := make([]bankingWitness, 0, len(permissionGranter))
		for _, w := range permissionGranter[:min(3, len(permissionGranter))] {
			evidence = append(evidence, *w)
		}
		out = append(out, controlFinding("android.accessibility.automated_permission_granting", "Accessibility-based permission-dialog interaction code",
			"An app-defined permission-granting module traverses and acts on accessibility nodes. This exposes automated permission-dialog interaction code; the dialogs affected, grants obtained and runtime invocation are not established.", "info", finding.KindInventory, evidence...))
	}
	if len(settingsDelegate) > 0 {
		evidence := make([]bankingWitness, 0, len(settingsDelegate))
		for _, w := range settingsDelegate[:min(3, len(settingsDelegate))] {
			evidence = append(evidence, *w)
		}
		out = append(out, controlFinding("android.accessibility.development_settings_navigation", "Accessibility interaction with developer-setting controls",
			"An app-defined settings/development module uses accessibility-node interactions. This provides a review indicator for guided settings navigation; changing Developer Options or enabling Wireless Debugging is not established without a resolved target control and state change.", "info", finding.KindInventory, evidence...))
	}
	if len(permissionDialogClicks) > 0 {
		out = append(out, controlFinding("android.accessibility.permission_dialog_auto_approval", "Accessibility click path targeting permission prompts",
			"A permission-granting module resolves an accessibility click action in a method containing permission-dialog labels. This establishes automated permission-prompt interaction code; the dialog's identity, whether Android grants the permission and runtime use are not proven.", "medium", finding.KindMalware, permissionDialogClicks...))
	}
	if len(wirelessDebuggingClicks) > 0 {
		out = append(out, controlFinding("android.control.wireless_debugging_accessibility_toggle", "Accessibility click path targeting Wireless Debugging controls",
			"A development-settings helper resolves an accessibility click action in a method containing Wireless Debugging controls. This establishes UI automation targeting the setting; it does not prove that debugging was enabled or a device was paired.", "medium", finding.KindMalware, wirelessDebuggingClicks...))
	}
	// A permission-prompt click and a Wireless Debugging click become a
	// materially stronger RAT capability when the same app also defines a
	// network dispatcher, transport, and several sensitive command handlers.
	// Keep each weaker observation above; this summary only expresses the
	// conjunction and still does not claim that the clicks or remote commands
	// executed on a device.
	if dispatcher != nil && websocket != nil && len(handlers) >= 4 && len(permissionDialogClicks) > 0 && len(wirelessDebuggingClicks) > 0 {
		evidence := []bankingWitness{*dispatcher, *websocket}
		for _, role := range []string{"filesystem", "device-control", "application-control", "screen-control", "messaging", "media"} {
			if item, ok := handlers[role]; ok {
				evidence = append(evidence, item)
			}
		}
		// Keep both the targeted label and resolved click for each UI action.
		for _, witnesses := range [][]bankingWitness{permissionDialogClicks, wirelessDebuggingClicks} {
			evidence = append(evidence, witnesses[:min(2, len(witnesses))]...)
		}
		out = append(out, controlFinding("android.rat.accessibility_permission_and_wireless_adb",
			"RAT command channel paired with automated permission and Wireless Debugging UI control",
			"App code combines a network command dispatcher and transport with multiple sensitive command handlers, accessibility click paths targeting permission prompts, and a separate click path targeting Wireless Debugging. This conjunction supports a high-priority remote-control capability that can automate privilege and ADB setup; successful grants, debugging activation, pairing, command receipt and runtime execution are not established by static evidence.",
			"high", finding.KindMalware, evidence...))
	}
	// This focused summary recognizes the static sequence exposed in recovered
	// app-owned DEX: sensitive permission-dialog automation, developer-options
	// setup, and a resolved ACTION_CLICK on the Wireless Debugging confirmation
	// dialog. It does not claim that the user granted permissions or that ADB was
	// enabled. All three independent behaviors are required to keep ordinary
	// permission helpers and generic accessibility code below HIGH.
	if len(permissionAutomation) > 0 && len(developerSetup) > 0 && len(wirelessDebugAutoAllow) > 0 {
		evidence := append([]bankingWitness{}, permissionAutomation[:min(2, len(permissionAutomation))]...)
		evidence = append(evidence, developerSetup[:min(2, len(developerSetup))]...)
		evidence = append(evidence, wirelessDebugAutoAllow[:min(2, len(wirelessDebugAutoAllow))]...)
		evidence = append(evidence, virusDialogDismissal[:min(1, len(virusDialogDismissal))]...)
		out = append(out, controlFinding("android.rat.accessibility_permission_developer_wireless_adb",
			"Accessibility automation for sensitive permissions and Wireless Debugging setup",
			"App-owned code combines Accessibility-based handling of sensitive permission prompts, a developer-options setup flow, and an explicit click on the Wireless Debugging network-confirmation dialog. This is a high-priority privilege and ADB setup capability; successful permission grants, Developer Options activation, device pairing and runtime execution are not established by static evidence.",
			"high", finding.KindMalware, evidence...))
	}
	return finding.Dedupe(out)
}

// androidControlAppCodeFile accepts ordinary outer-app code and recovered DEX
// only when its owning recovered APK manifest and package namespace establish
// that the class belongs to that app. Recovered code may inherit library flags
// from its container, so those flags alone cannot discard an owned app class.
func androidControlAppCodeFile(result *types.AnalysisResult, path string, file *types.FileAnalysis, owners map[string]string) bool {
	if result == nil || file == nil || file.SmaliClass == nil {
		return false
	}
	if file.IsAppCode && !file.IsLibrary && !file.SmaliClass.IsLibrary {
		return bankingOuterFile(result, path, file, owners)
	}
	owner := owners[file.Hash]
	if owner == "" || manifestReachabilityScope(path, file, owners) == "outer" {
		return false
	}
	packageName := bankingEmbeddedManifestPackage(result, owner)
	if packageName == "" {
		return false
	}
	className := serviceClassDescriptor(file.SmaliClass.Name)
	packagePath := strings.ReplaceAll(packageName, ".", "/")
	return className == packagePath || strings.HasPrefix(className, packagePath+"/")
}

func controlPermissionAutomationEvidence(path, class string, method types.SmaliMethod) *bankingWitness {
	if !strings.Contains(strings.ToLower(class), "permissiongranter") {
		return nil
	}
	accessibility, sensitive := false, false
	var label string
	var line int
	for _, call := range method.Invokes {
		owner := serviceClassDescriptor(call.Class)
		if owner == "android/accessibilityservice/AccessibilityService" || owner == "android/view/accessibility/AccessibilityNodeInfo" {
			accessibility = true
		}
	}
	identity := strings.ToLower(class + " " + method.Name)
	for _, literal := range method.StringConsts {
		value := strings.ToLower(literal.Value)
		if strings.Contains(value, "camera") || strings.Contains(value, "microphone") || strings.Contains(value, "media projection") ||
			strings.Contains(value, "screen capture") || strings.Contains(value, "android.permission.camera") || strings.Contains(value, "record_audio") {
			sensitive, label, line = true, literal.Value, literal.Line
			break
		}
	}
	if !sensitive {
		sensitive = strings.Contains(identity, "camera") || strings.Contains(identity, "microphone") || strings.Contains(identity, "mediaprojection")
	}
	if !accessibility || !sensitive {
		return nil
	}
	if label == "" {
		label = method.Name
		line = method.LineStart
	}
	return &bankingWitness{finding.Location{File: path, Class: class, Method: method.Name, Line: line}, "Sensitive permission-dialog handling through Accessibility APIs: " + label}
}

func controlDeveloperSetupEvidence(path, class string, method types.SmaliMethod) *bankingWitness {
	lowerClass := strings.ToLower(class)
	if !strings.Contains(lowerClass, "opendevelopmentdelegate") && !strings.Contains(lowerClass, "startopendevelopmentdelegate") {
		return nil
	}
	for _, literal := range method.StringConsts {
		lower := strings.ToLower(literal.Value)
		if strings.Contains(lower, "developer options") || strings.Contains(lower, "developer option") ||
			strings.Contains(lower, "build number") || strings.Contains(lower, "openDevOpt") ||
			strings.Contains(lower, "开发者选项") || strings.Contains(lower, "无线调试") {
			return &bankingWitness{finding.Location{File: path, Class: class, Method: method.Name, Line: literal.Line}, literal.Value}
		}
	}
	// Kotlin callback classes often retain the original helper name while
	// moving strings into a caller. Keep this corroboration only for the
	// specific version/build-number setup steps, not arbitrary accessibility
	// helpers with a settings-like class name.
	for _, marker := range []string{"findbuildnumbernode", "enterversioninfopage", "findandclickmotoversioninfo"} {
		if strings.Contains(lowerClass, marker) {
			return &bankingWitness{finding.Location{File: path, Class: class, Method: method.Name, Line: method.LineStart}, "Developer-options navigation helper: " + class}
		}
	}
	return nil
}

func controlWirelessDebugAutoAllowEvidence(path, class string, method types.SmaliMethod) *bankingWitness {
	if !strings.Contains(strings.ToLower(class), "handlewifidebugnetworkdialog") {
		return nil
	}
	button, alwaysUse, findByID := false, false, false
	for _, literal := range method.StringConsts {
		switch strings.ToLower(literal.Value) {
		case "android:id/button1":
			button = true
		case "android:id/alwaysuse":
			alwaysUse = true
		}
	}
	for _, call := range method.Invokes {
		if serviceClassDescriptor(call.Class) == "android/view/accessibility/AccessibilityNodeInfo" && call.Method == "findAccessibilityNodeInfosByViewId" {
			findByID = true
		}
	}
	click := controlAccessibilityResolvedClickEvidence(path, class, method)
	if !button || !alwaysUse || !findByID || click == nil {
		return nil
	}
	return &bankingWitness{finding.Location{File: path, Class: class, Method: method.Name, Line: click.location.Line}, "Wireless Debugging confirmation controls selected by view ID and activated with resolved ACTION_CLICK=16"}
}

func controlVirusDialogDismissalEvidence(path, class string, method types.SmaliMethod) *bankingWitness {
	if !strings.Contains(strings.ToLower(class), "handleviruscontroldialog") {
		return nil
	}
	textSearch, click := false, false
	for _, call := range method.Invokes {
		owner := serviceClassDescriptor(call.Class)
		if owner == "android/view/accessibility/AccessibilityNodeInfo" && call.Method == "findAccessibilityNodeInfosByText" {
			textSearch = true
		}
	}
	if action := controlAccessibilityResolvedClickEvidence(path, class, method); action != nil {
		click = true
	}
	if !textSearch || !click {
		return nil
	}
	for _, literal := range method.StringConsts {
		if strings.Contains(strings.ToLower(literal.Value), "取消管控") || strings.Contains(strings.ToLower(literal.Value), "virus_control_dialog_keywords") {
			return &bankingWitness{finding.Location{File: path, Class: class, Method: method.Name, Line: literal.Line}, "Accessibility dismissal of a virus-control warning dialog: " + literal.Value}
		}
	}
	return nil
}

// controlAccessibilityClickEvidence ties a target label in an app-defined
// settings helper to a resolved ACTION_CLICK (16) invocation. It deliberately
// ignores generic node traversal and unresolved action constants.
func controlAccessibilityClickEvidence(path, class string, method types.SmaliMethod, targetTerms ...string) []bankingWitness {
	target := controlAccessibilityTargetEvidence(path, class, method, targetTerms...)
	click := controlAccessibilityResolvedClickEvidence(path, class, method)
	if target == nil || click == nil {
		return nil
	}
	return []bankingWitness{*target, *click}
}

// controlAccessibilityClassClickEvidence accepts helper-split implementations
// only when the method carrying the specific UI label directly calls the
// method containing the resolved AccessibilityNodeInfo.ACTION_CLICK.
func controlAccessibilityClassClickEvidence(path string, class *types.SmaliClass, targetTerms ...string) []bankingWitness {
	if class == nil {
		return nil
	}
	clicks := make(map[string]bankingWitness)
	for i := range class.Methods {
		method := &class.Methods[i]
		if click := controlAccessibilityResolvedClickEvidence(path, class.Name, *method); click != nil {
			clicks[method.Name+"("+method.Params+")"+method.ReturnType] = *click
		}
	}
	for i := range class.Methods {
		targetMethod := &class.Methods[i]
		target := controlAccessibilityTargetEvidence(path, class.Name, *targetMethod, targetTerms...)
		if target == nil {
			continue
		}
		targetMethodID := targetMethod.Name + "(" + targetMethod.Params + ")" + targetMethod.ReturnType
		if click, ok := clicks[targetMethodID]; ok {
			return []bankingWitness{*target, click}
		}
		for _, call := range targetMethod.Invokes {
			if serviceClassDescriptor(call.Class) != serviceClassDescriptor(class.Name) {
				continue
			}
			callID := call.Method + "(" + call.Params + ")" + call.ReturnType
			if click, ok := clicks[callID]; ok {
				return []bankingWitness{*target, click}
			}
		}
	}
	return nil
}

func controlAccessibilityTargetEvidence(path, class string, method types.SmaliMethod, targetTerms ...string) *bankingWitness {
	for _, literal := range method.StringConsts {
		lower := strings.ToLower(literal.Value)
		for _, term := range targetTerms {
			if strings.Contains(lower, term) {
				return &bankingWitness{finding.Location{File: path, Class: class, Method: method.Name, Line: literal.Line}, literal.Value}
			}
		}
	}
	return nil
}

func controlAccessibilityResolvedClickEvidence(path, class string, method types.SmaliMethod) *bankingWitness {
	if len(method.Body) == 0 {
		return nil
	}
	values := newControlLiterals()
	for offset, raw := range method.Body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if strings.HasPrefix(line, "invoke-") {
			call, ok := parseCryptoInvoke(line)
			if ok && serviceClassDescriptor(call.classDesc) == "android/view/accessibility/AccessibilityNodeInfo" &&
				call.method == "performAction" && strings.HasSuffix(call.raw, "->performAction(I)Z") &&
				len(call.registers) == 2 && values.ints[call.registers[1]] == 16 {
				return &bankingWitness{finding.Location{File: path, Class: class, Method: method.Name, Line: method.LineStart + offset}, call.raw + "; resolved ACTION_CLICK=16"}
			}
			continue
		}
		values.step(line)
	}
	return nil
}

func controlCommandHandlerRole(name string) string {
	switch {
	case strings.Contains(name, "filecommandhandler"):
		return "filesystem"
	case strings.Contains(name, "unlockcommandhandler") || strings.Contains(name, "adbtunnelcommandhandler"):
		return "device-control"
	case strings.Contains(name, "appcommandhandler"):
		return "application-control"
	case strings.Contains(name, "blackscreencommandhandler"):
		return "screen-control"
	case strings.Contains(name, "smscontactscommandhandler"):
		return "messaging"
	case strings.Contains(name, "mediacommandhandler"):
		return "media"
	default:
		return ""
	}
}

func controlFinding(rule, title, description, severity string, kind finding.Kind, evidence ...bankingWitness) finding.Finding {
	item := finding.FromLegacy(finding.LegacyInput{RuleID: rule, Detector: "android_control_correlation", Kind: kind,
		Category: string(types.CategoryMalware), Title: title, Description: description, Severity: severity,
		Confidence: .88, EvidenceType: "static_call_chain", Evidence: evidence[0].value, Location: evidence[0].location})
	for _, witness := range evidence[1:] {
		item.Evidence = append(item.Evidence, finding.NewEvidence("static_call_chain", "Supporting app call or declaration", witness.value, witness.location))
		if !slices.Contains(item.Locations, witness.location) {
			item.Locations = append(item.Locations, witness.location)
		}
	}
	status := "heuristic"
	if kind == finding.KindInventory {
		status = "observation"
	}
	item.Explanation = &finding.Explanation{Status: status, Summary: description,
		Limitations: []string{"Static class and call-site evidence does not prove the code was invoked, special permissions were granted, or an operation succeeded."}}
	return item
}
