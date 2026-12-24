package pipeline

import (
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

type privilegedReflectionBinding struct {
	node   *bankingMethodNode
	lookup types.Invoke
	invoke bankingWitness
}

func privilegedFamily(class string) string {
	return strings.SplitN(serviceClassDescriptor(class), "$", 2)[0]
}

func privilegedMethodReferences(node *bankingMethodNode, names ...string) bool {
	for _, name := range names {
		for _, literal := range node.method.StringConsts {
			if serviceClassDescriptor(literal.Value) == name {
				return true
			}
		}
		for _, raw := range node.method.Body {
			parts := strings.Fields(strings.ReplaceAll(strings.TrimSpace(raw), ",", " "))
			if len(parts) == 3 && parts[0] == "const-class" && serviceClassDescriptor(parts[2]) == name {
				return true
			}
		}
	}
	return false
}

func privilegedInvocationResult(method *types.SmaliMethod, line int) (string, int) {
	for i, raw := range method.Body {
		current := method.LineStart + i
		if current <= line {
			continue
		}
		code := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if code == "" || strings.HasPrefix(code, ".") {
			continue
		}
		register, ok := moveResultObjectRegister(code)
		if ok {
			return register, current
		}
		break
	}
	return "", 0
}

// Recognize app reflection wrappers by their implementations, rather than by a
// class name such as Reflector. A string or an unresolved wrapper is insufficient.
func privilegedReflectionWrappers(methods map[string]*bankingMethodNode) (map[string]bool, map[string]bool) {
	lookups, invokers := map[string]bool{}, map[string]bool{}
	for key, node := range methods {
		if node.method.Params == "Ljava/lang/String;[Ljava/lang/Class;" && serviceClassDescriptor(node.method.ReturnType) == serviceClassDescriptor(node.class.Name) {
			lookups[key] = len(bankingWalkWitnesses(node, methods, func(_ *bankingMethodNode, call types.Invoke) bool {
				return serviceClassDescriptor(call.Class) == "java/lang/Class" && (call.Method == "getMethod" || call.Method == "getDeclaredMethod")
			})) > 0
		}
		if node.method.Params == "[Ljava/lang/Object;" && node.method.ReturnType == "Ljava/lang/Object;" {
			invokers[key] = len(bankingWalkWitnesses(node, methods, func(_ *bankingMethodNode, call types.Invoke) bool {
				return serviceClassDescriptor(call.Class) == "java/lang/reflect/Method" && call.Method == "invoke"
			})) > 0
		}
	}
	return lookups, invokers
}

func privilegedReflectedOperations(methods map[string]*bankingMethodNode) map[string][]privilegedReflectionBinding {
	out := map[string][]privilegedReflectionBinding{}
	lookups, invokers := privilegedReflectionWrappers(methods)
	isInvoke := func(call types.Invoke) bool {
		return serviceClassDescriptor(call.Class) == "java/lang/reflect/Method" && call.Method == "invoke" || invokers[bankingInvokeTargetSignature(call)]
	}
	for _, node := range bankingSortedMethods(methods) {
		for _, lookup := range node.method.Invokes {
			if !(serviceClassDescriptor(lookup.Class) == "java/lang/Class" && (lookup.Method == "getMethod" || lookup.Method == "getDeclaredMethod")) && !lookups[bankingInvokeTargetSignature(lookup)] {
				continue
			}
			lookup.Registers = bankingCallRegisters(lookup)
			operation, ok := controlStringArgument(*node.method, lookup, 1)
			if !ok || operation != "setActivityController" && operation != "shellCommand" && operation != "installPackage" {
				continue
			}
			register, line := privilegedInvocationResult(node.method, lookup.Line)
			if register == "" {
				continue
			}
			var invoked bankingWitness
			for _, call := range node.method.Invokes {
				registers := bankingCallRegisters(call)
				if call.Line > line && len(registers) > 0 && isInvoke(call) && bankingObjectPassedBetween(node.method, register, line, call.Line, registers[:1]) {
					invoked = privilegedNodeWitness(node, call.Line, call.FullSignature())
					break
				}
			}
			// Some wrappers retain the selected Method in an instance field and
			// call it later. Follow only that exact field within its app family.
			if invoked.value == "" {
				for _, field := range node.method.FieldAccesses {
					if !field.IsWrite || field.Line <= line {
						continue
					}
					index := field.Line - node.method.LineStart
					if index < 0 || index >= len(node.method.Body) {
						continue
					}
					parts := strings.Fields(strings.ReplaceAll(node.method.Body[index], ",", " "))
					if len(parts) < 2 || !strings.HasPrefix(parts[0], "iput-object") || !bankingObjectPassedBetween(node.method, register, line, field.Line, parts[1:2]) {
						continue
					}
					for _, later := range bankingSortedMethods(methods) {
						if privilegedFamily(later.class.Name) != privilegedFamily(node.class.Name) {
							continue
						}
						for _, read := range later.method.FieldAccesses {
							if !read.IsRead || serviceClassDescriptor(read.Class) != serviceClassDescriptor(field.Class) || read.Field != field.Field || read.Type != field.Type {
								continue
							}
							idx := read.Line - later.method.LineStart
							if idx < 0 || idx >= len(later.method.Body) {
								continue
							}
							tokens := strings.Fields(strings.ReplaceAll(later.method.Body[idx], ",", " "))
							if len(tokens) < 2 || !strings.HasPrefix(tokens[0], "iget-object") {
								continue
							}
							for _, call := range later.method.Invokes {
								args := bankingCallRegisters(call)
								if operation == "setActivityController" && privilegedControllerArgument(later, call, methods) == "" {
									continue
								}
								if call.Line > read.Line && len(args) > 0 && isInvoke(call) && bankingObjectPassedBetween(later.method, tokens[1], read.Line, call.Line, args[:1]) {
									invoked = privilegedNodeWitness(later, call.Line, field.Class+"->"+field.Field+": "+call.FullSignature())
									break
								}
							}
							if invoked.value != "" {
								break
							}
						}
						if invoked.value != "" {
							break
						}
					}
					if invoked.value != "" {
						break
					}
				}
			}
			if invoked.value != "" {
				out[operation] = append(out[operation], privilegedReflectionBinding{node, lookup, invoked})
			}
		}
	}
	return out
}

func androidHiddenPrivilegedAPIFindings(result *types.AnalysisResult, methods map[string]*bankingMethodNode, permissions map[string]bankingWitness) []finding.Finding {
	reflected := privilegedReflectedOperations(methods)
	var out []finding.Finding
	for _, node := range bankingSortedMethods(methods) {
		for _, call := range node.method.Invokes {
			class := serviceClassDescriptor(call.Class)
			if call.Method == "setActivityController" && strings.HasPrefix(call.Params, "Landroid/app/IActivityController;") && (class == "android/app/IActivityManager" || class == "android/app/ActivityManagerNative" || class == "android/app/ActivityManager") {
				reflected["setActivityController"] = append(reflected["setActivityController"], privilegedReflectionBinding{node, call, privilegedNodeWitness(node, call.Line, call.FullSignature())})
			}
			if call.Method == "installPackage" && (class == "android/content/pm/PackageManager" || class == "android/content/pm/IPackageManager") && strings.Contains(call.Params, "Landroid/content/pm/IPackageInstallObserver") {
				evidence := []bankingWitness{privilegedNodeWitness(node, call.Line, call.FullSignature())}
				if permission, ok := permissions["INSTALL_PACKAGES"]; ok {
					evidence = append(evidence, permission)
				}
				outItem := privilegedOperationFinding("android.installation.hidden_package_manager", "Hidden PackageManager installation capability", "App code directly invokes the hidden installPackage API with an IPackageInstallObserver/2 callback. Signature permission grants and successful silent installation remain unverified.", "high", finding.KindMalware, evidence)
				out = append(out, outItem)
			}
		}
	}
	for _, binding := range reflected["shellCommand"] {
		if !privilegedMethodReferences(binding.node, "android/os/ShellCallback") || !privilegedMethodReferences(binding.node, "android/app/ActivityManager", "android/app/ActivityManagerNative", "android/app/IActivityManager", "android/app/IActivityManager$Stub", "android/os/IBinder") {
			continue
		}
		evidence := []bankingWitness{privilegedNodeWitness(binding.node, binding.lookup.Line, "shellCommand selected by "+binding.lookup.FullSignature()), binding.invoke, privilegedNodeWitness(binding.node, binding.node.method.LineStart, "ActivityManager/Binder target and android.os.ShellCallback parameter")}
		out = append(out, privilegedOperationFinding("android.execution.hidden_binder_shell", "Hidden Binder shell-command execution capability", "App code selects the hidden shellCommand API on an ActivityManager/Binder target with a ShellCallback parameter and invokes the selected reflected method. This exposes privileged shell-command execution capability without requiring an su subprocess; Android permission checks and successful execution remain unverified.", "high", finding.KindMalware, evidence))
	}
	for _, node := range bankingSortedMethods(methods) {
		for _, call := range node.method.Invokes {
			class := serviceClassDescriptor(call.Class)
			if call.Method == "shellCommand" && (class == "android/os/IBinder" || class == "android/app/IActivityManager") && strings.Contains(call.Params, "Landroid/os/ShellCallback;") {
				out = append(out, privilegedOperationFinding("android.execution.hidden_binder_shell", "Hidden Binder shell-command execution capability", "App code directly invokes Binder shellCommand with a ShellCallback. Android permission checks and successful command execution remain unverified.", "high", finding.KindMalware, []bankingWitness{privilegedNodeWitness(node, call.Line, call.FullSignature())}))
			}
		}
	}
	for _, binding := range reflected["installPackage"] {
		if !privilegedMethodReferences(binding.node, "android/content/pm/IPackageInstallObserver", "android/content/pm/IPackageInstallObserver2") {
			continue
		}
		var manager []bankingWitness
		for _, call := range binding.node.method.Invokes {
			if call.Method == "getPackageManager" && call.ReturnType == "Landroid/content/pm/PackageManager;" {
				manager = append(manager, privilegedNodeWitness(binding.node, call.Line, call.FullSignature()))
			}
		}
		if len(manager) == 0 {
			continue
		}
		evidence := append(manager, privilegedNodeWitness(binding.node, binding.lookup.Line, "installPackage with IPackageInstallObserver: "+binding.lookup.FullSignature()), binding.invoke)
		if permission, ok := permissions["INSTALL_PACKAGES"]; ok {
			evidence = append(evidence, permission)
		}
		out = append(out, privilegedOperationFinding("android.installation.hidden_package_manager", "Hidden PackageManager installation capability", "App code obtains PackageManager, selects installPackage with an IPackageInstallObserver/2 parameter and invokes the selected reflected method. This is a privileged installation path in addition to public PackageInstaller sessions; signature permissions and successful silent installation remain unverified.", "high", finding.KindMalware, evidence))
	}
	for _, node := range bankingSortedMethods(methods) {
		var evidence []bankingWitness
		for _, call := range node.method.Invokes {
			if serviceClassDescriptor(call.Class) != "java/lang/Runtime" || call.Method != "exec" || !strings.HasPrefix(call.Params, "Ljava/lang/String;") {
				continue
			}
			call.Registers = bankingCallRegisters(call)
			value, ok := controlStringArgument(*node.method, call, 1)
			fields := strings.Fields(value)
			if ok && len(fields) >= 2 && (fields[0] == "dumpsys" || fields[0] == "/system/bin/dumpsys") && (fields[1] == "activity" || fields[1] == "window") {
				evidence = append(evidence, privilegedNodeWitness(node, call.Line, "Executed foreground-observation command: "+value))
			}
		}
		if len(evidence) == 0 {
			continue
		}
		commandCount := len(evidence)
		for _, call := range node.method.Invokes {
			if serviceClassDescriptor(call.Class) != "java/lang/String" || call.Method != "contains" && call.Method != "startsWith" {
				continue
			}
			call.Registers = bankingCallRegisters(call)
			value, ok := controlStringArgument(*node.method, call, 1)
			if ok && slices.Contains([]string{"mFocusedActivity", "mFocusedActivity:", "mResumedActivity", "mResumedActivity:", "mCurrentFocus", "mFocusedApp"}, value) {
				evidence = append(evidence, privilegedNodeWitness(node, call.Line, "Parses foreground marker: "+value))
			}
		}
		if len(evidence) == commandCount {
			continue
		}
		item := privilegedOperationFinding("android.observation.dumpsys_foreground_activity", "Foreground activity observation through dumpsys", "App code executes dumpsys activity/window and parses focused or resumed activity markers in the same method. This exposes foreground-app observation capability; it does not establish successful access, banking targets or malicious intent.", "medium", finding.KindInventory, evidence)
		item.Category = string(types.CategoryForegroundAppObservation)
		out = append(out, item)
	}
	for _, binding := range reflected["setActivityController"] {
		family := privilegedFamily(binding.node.class.Name)
		var controller *bankingMethodNode
		var manager bool
		for _, node := range bankingSortedMethods(methods) {
			if privilegedFamily(node.class.Name) != family {
				continue
			}
			manager = manager || privilegedMethodReferences(node, "android/app/ActivityManagerNative", "android/app/IActivityManager$Stub", "android/app/IActivityManager")
			for _, call := range node.method.Invokes {
				manager = manager || call.Method == "setActivityController" && (serviceClassDescriptor(call.Class) == "android/app/IActivityManager" || serviceClassDescriptor(call.Class) == "android/app/ActivityManagerNative" || serviceClassDescriptor(call.Class) == "android/app/ActivityManager")
			}
			if serviceClassDescriptor(node.class.SuperClass) == "android/app/IActivityController$Stub" && node.method.Name == "activityStarting" && node.method.Params == "Landroid/content/Intent;Ljava/lang/String;" {
				for _, registration := range bankingSortedMethods(methods) {
					if registration.path != binding.invoke.location.File || registration.method.Name != binding.invoke.location.Method {
						continue
					}
					for _, call := range registration.method.Invokes {
						if call.Line == binding.invoke.location.Line && privilegedControllerArgument(registration, call, methods) == serviceClassDescriptor(node.class.Name) {
							controller = node
						}
					}
				}
			}
		}
		if controller == nil || !manager {
			continue
		}
		evidence := []bankingWitness{privilegedNodeWitness(binding.node, binding.lookup.Line, "setActivityController selected by "+binding.lookup.FullSignature()), binding.invoke, privilegedNodeWitness(controller, controller.method.LineStart, "IActivityController$Stub.activityStarting callback")}
		if permission, ok := permissions["SET_ACTIVITY_WATCHER"]; ok {
			evidence = append(evidence, permission)
		}
		description := "App code constructs an IActivityController$Stub.activityStarting callback and passes that instance as the first setActivityController argument directly or through the selected reflected method's argument array in the same app class family alongside ActivityManagerNative/IActivityManager access. This can intercept application launches globally when platform privileges permit; code and requested permissions do not establish an actual platform grant or rootkit deployment."
		if launches := bankingWalkWitnesses(controller, methods, func(_ *bankingMethodNode, call types.Invoke) bool {
			return call.Method == "startActivity" && strings.HasPrefix(call.Params, "Landroid/content/Intent;")
		}); len(launches) > 0 {
			evidence = append(evidence, launches...)
			description += " The activityStarting callback also has a bounded app call/registered callback path to startActivity, enabling replacement UI launches."
		}
		out = append(out, privilegedOperationFinding("android.interception.activity_controller", "System activity-controller launch interception capability", description, "high", finding.KindMalware, evidence))
	}
	return out
}
