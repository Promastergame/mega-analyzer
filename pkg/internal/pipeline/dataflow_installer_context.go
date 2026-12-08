package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/types"
)

const frameworkSDKFlow = "framework_sdk_dispatch"
const localInstallerFlow = "local_installer_input"

// Keep flows visible while separating SDK plumbing and local installer input
// from a demonstrated attacker-controlled vulnerability. This does not hide
// arbitrary flows just because their enclosing file is a library.
func installerDataFlowContext(flow types.DataFlowFinding, result *types.AnalysisResult, installerPath string) string {
	file := result.Files[flow.Location.File]
	if file == nil || file.SmaliClass == nil {
		return ""
	}
	if flow.Location.File == installerPath && (flow.Category == "reflection_invocation" || flow.Category == "path_traversal") {
		local := true
		for _, source := range strings.Split(flow.Source, " | ") {
			if !strings.HasPrefix(source, "Ljava/io/FileInputStream;->read(") && !strings.HasPrefix(source, "Landroid/content/SharedPreferences;->getString(") {
				local = false
			}
		}
		if local {
			return localInstallerFlow
		}
	}
	if !file.IsLibrary || file.IsAppCode {
		return ""
	}
	for _, method := range file.SmaliClass.Methods {
		if !strings.HasSuffix(flow.Location.Method, "->"+method.Name+"("+method.Params+")"+method.ReturnType) {
			continue
		}
		literals := map[string]bool{}
		for _, value := range method.StringConsts {
			literals[value.Value] = true
		}
		if method.Name == "onPrepareActionMode" && method.Params == "Landroid/view/ActionMode;Landroid/view/Menu;" &&
			literals["com.android.internal.view.menu.MenuBuilder"] && literals["removeItemAt"] &&
			literals["android.intent.action.PROCESS_TEXT"] && literals["android.intent.extra.PROCESS_TEXT_READONLY"] &&
			strings.HasPrefix(flow.Source, "Landroid/content/Intent;->getAction(") &&
			(flow.Category == "reflection_invocation" || flow.Category == "dynamic_class_loading") {
			return frameworkSDKFlow
		}
		if strings.HasPrefix(serviceClassDescriptor(file.SmaliClass.SuperClass), "androidx/activity/result/") &&
			literals["androidx.activity.result.contract.action.REQUEST_PERMISSIONS"] &&
			literals["androidx.activity.result.contract.extra.ACTIVITY_OPTIONS_BUNDLE"] &&
			flow.Category == "intent_redirection" && strings.HasPrefix(flow.Source, "Landroid/content/Intent;->getExtras(") &&
			strings.HasPrefix(flow.Sink, "Landroid/app/Activity;->startActivityForResult(") {
			return frameworkSDKFlow
		}
	}
	return ""
}
