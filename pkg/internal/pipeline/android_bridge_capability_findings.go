package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func bankingBridgeNativeWitnesses(result *types.AnalysisResult) []bankingWitness {
	type node struct {
		class, file string
		method      *types.SmaliMethod
	}
	nodes := map[string]node{}
	var entries []string
	owners := recoveredManifestOwners(result)
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || file.IsLibrary || !file.IsAppCode || file.SmaliClass == nil || !bankingOuterFile(result, path, file, owners) {
			continue
		}
		class := file.SmaliClass
		for i := range class.Methods {
			m := &class.Methods[i]
			key := ussdMethodKey(class.Name, m.Name, m.Params, m.ReturnType)
			nodes[key] = node{class.Name, path, m}
			if m.Access.IsPublic() && hasJavascriptInterfaceAnnotationInLines(m.Body) {
				entries = append(entries, key)
			}
		}
	}
	var out []bankingWitness
	for _, entry := range entries {
		type step struct {
			key   string
			chain []string
		}
		queue := []step{{entry, []string{entry}}}
		seen := map[string]bool{}
		for at := 0; at < len(queue) && at < 256; at++ {
			current := queue[at]
			if seen[current.key] || len(current.chain) > 12 {
				continue
			}
			seen[current.key] = true
			n, ok := nodes[current.key]
			if !ok {
				continue
			}
			for _, call := range n.method.Invokes {
				key := ussdMethodKey(call.Class, call.Method, call.Params, call.ReturnType)
				if bankingNativeCapability(call) {
					chain := append(append([]string{}, current.chain...), key)
					out = append(out, bankingWitness{finding.Location{File: n.file, Class: n.class, Method: n.method.Name, Line: call.Line}, "Bounded exact-call path: " + strings.Join(chain, " -> ")})
					if len(out) >= 16 {
						return out
					}
				}
				if _, exists := nodes[key]; exists && !seen[key] {
					queue = append(queue, step{key, append(append([]string{}, current.chain...), key)})
				}
			}
		}
	}
	return out
}

func bankingNativeCapability(call types.Invoke) bool {
	c := serviceClassDescriptor(call.Class)
	switch c {
	case "android/telephony/SmsManager":
		return call.Method == "sendTextMessage" || call.Method == "sendMultipartTextMessage" || call.Method == "sendDataMessage"
	case "android/telephony/TelephonyManager":
		return call.Method == "sendUssdRequest"
	case "com/google/firebase/database/DatabaseReference":
		return call.Method == "setValue" || call.Method == "updateChildren"
	case "android/service/notification/NotificationListenerService":
		return call.Method == "cancelNotification" || call.Method == "cancelAllNotifications"
	case "java/lang/Runtime":
		return call.Method == "exec"
	case "java/lang/ProcessBuilder":
		return call.Method == "start"
	}
	return false
}
