package pipeline

import (
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func privilegedScheduledWorkerClass(node *bankingMethodNode, call types.Invoke) string {
	call.Registers = bankingCallRegisters(call)
	if call.Method != "<init>" || !strings.HasPrefix(serviceClassDescriptor(call.Class), "androidx/work/") || !strings.Contains(call.Class, "WorkRequest$Builder") || !strings.HasPrefix(call.Params, "Ljava/lang/Class;") || len(call.Registers) < 2 || !bankingWorkRequestEnqueued(node, call) {
		return ""
	}
	worker := ""
	for i, raw := range node.method.Body {
		if node.method.LineStart+i >= call.Line {
			break
		}
		code := strings.TrimSpace(raw)
		if parts := bankingConstClass.FindStringSubmatch(code); len(parts) == 3 && parts[1] == call.Registers[1] {
			worker = serviceClassDescriptor(parts[2])
		} else if parseDestRegister(code) == call.Registers[1] {
			worker = ""
		}
	}
	return worker
}

// Subclass declarations expose app-owned work even when the only existing
// WorkManager rule match came from androidx internals. Scheduling and boot
// execution require separate code witnesses; nearby receivers do not prove it.
func androidAppWorkerFindings(result *types.AnalysisResult, methods map[string]*bankingMethodNode, manifest *axml.Manifest) []finding.Finding {
	classes := map[string]*bankingMethodNode{}
	for _, node := range bankingSortedMethods(methods) {
		classes[serviceClassDescriptor(node.class.Name)] = node
	}
	var out []finding.Finding
	for _, owner := range bankingSortedMethods(methods) {
		name := serviceClassDescriptor(owner.class.Name)
		if classes[name] != owner || owner.class.IsAbstract() {
			continue
		}
		seen := map[string]bool{}
		base := name
		var callback *bankingMethodNode
		worker := false
		for len(seen) < 32 && !seen[base] {
			seen[base] = true
			if base == "androidx/work/Worker" || base == "androidx/work/CoroutineWorker" || base == "androidx/work/ListenableWorker" {
				worker = true
				break
			}
			parent := classes[base]
			if parent == nil {
				break
			}
			if callback == nil {
				for _, signature := range []string{"->doWork()Landroidx/work/ListenableWorker$Result;", "->doWork(Lkotlin/coroutines/Continuation;)Ljava/lang/Object;", "->startWork()Lcom/google/common/util/concurrent/ListenableFuture;"} {
					if candidate := methods["L"+base+";"+signature]; candidate != nil && !candidate.method.Access.IsAbstract() {
						callback = candidate
						break
					}
				}
			}
			base = serviceClassDescriptor(parent.class.SuperClass)
		}
		if !worker || callback == nil {
			continue
		}
		evidence := []bankingWitness{privilegedNodeWitness(owner, 1, "App-owned WorkManager subclass: "+owner.class.Name+" extends "+owner.class.SuperClass), privilegedNodeWitness(callback, callback.method.LineStart, callback.method.FullSignature(callback.class.Name))}
		severity, title := "info", "App-owned WorkManager worker implementation"
		description := "The app defines a concrete Worker/CoroutineWorker/ListenableWorker subclass with a work callback. Its implementation is inventoried independently of androidx scheduling internals. A subclass declaration alone does not establish scheduling, boot execution or persistence abuse."
		for _, scheduler := range bankingSortedMethods(methods) {
			var schedule []bankingWitness
			for _, call := range scheduler.method.Invokes {
				if privilegedScheduledWorkerClass(scheduler, call) == name {
					schedule = append(schedule, privilegedNodeWitness(scheduler, call.Line, "Worker class passed to a WorkRequest builder whose built request is enqueued: "+call.FullSignature()))
				}
			}
			if len(schedule) == 0 {
				continue
			}
			evidence = append(evidence, schedule...)
			title = "App-owned WorkManager worker is enqueued"
			description = "The app defines a concrete WorkManager worker and passes its class to a WorkRequest builder whose built request reaches WorkManager.enqueue. This establishes app-owned background scheduling; it does not establish malicious persistence or successful execution."
			for _, receiver := range manifest.Receivers {
				if !slices.Contains(manifest.Permissions, "android.permission.RECEIVE_BOOT_COMPLETED") {
					continue
				}
				if receiver.Enabled != nil && !*receiver.Enabled {
					continue
				}
				boot := false
				for _, filter := range receiver.IntentFilts {
					for _, action := range filter.Actions {
						boot = boot || action == "android.intent.action.BOOT_COMPLETED" || action == "android.intent.action.LOCKED_BOOT_COMPLETED"
					}
				}
				if !boot {
					continue
				}
				entry := methods["L"+serviceClassDescriptor(manifestComponentName(manifest.Package, receiver.Name))+";->onReceive(Landroid/content/Context;Landroid/content/Intent;)V"]
				if entry == nil {
					continue
				}
				path := bankingWalkWitnesses(entry, methods, func(node *bankingMethodNode, call types.Invoke) bool {
					return node == scheduler && privilegedScheduledWorkerClass(node, call) == name
				})
				if len(path) == 0 {
					continue
				}
				evidence = append(evidence, bankingWitness{finding.Location{File: "AndroidManifest.xml", Line: 1}, "Enabled boot receiver: " + receiver.Name})
				evidence = append(evidence, path...)
				severity, title = "medium", "Boot receiver schedules an app-owned WorkManager worker"
				description = "An enabled manifest boot receiver has a bounded app call path to construction and enqueueing of this app-owned WorkManager worker. This establishes boot-triggered background scheduling capability; legitimate applications also use this mechanism, and static evidence does not establish persistence abuse or successful execution."
				break
			}
			if severity == "medium" {
				break
			}
		}
		item := privilegedOperationFinding("android.persistence.app_work_manager_worker", title, description, severity, finding.KindInventory, evidence)
		item.Category = "persistence"
		out = append(out, item)
	}
	return out
}
