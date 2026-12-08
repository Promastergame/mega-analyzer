package pipeline

import (
	"path/filepath"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

func manifestReachabilityScope(path string, f *types.FileAnalysis, owners map[string]string) string {
	if x := owners[f.Hash]; x != "" {
		if x == "AndroidManifest.xml" {
			return "outer"
		}
		if i := strings.LastIndex(x, "!/"); i >= 0 {
			return x[:i]
		}
		return x
	}
	path = strings.ReplaceAll(path, "\\", "/")
	if i := strings.LastIndex(path, "!/"); i >= 0 {
		container := path[:i]
		// Sibling DEX files belong to one APK. Embedded APKs retain their
		// boundary, including when their DEX files also use virtual paths.
		if isPrimaryMultidexName(filepath.Base(container)) {
			container = strings.TrimSuffix(container, filepath.Base(container))
			container = strings.TrimSuffix(container, "!/")
			container = strings.TrimSuffix(container, "/")
			if container == "" {
				return "outer"
			}
		}
		return container
	}
	if i := strings.Index(path, "#code/"); i >= 0 {
		return path[:i]
	}
	if isRecoveredContainerPath(path) {
		return f.Hash
	}
	return "outer"
}

func isPrimaryMultidexName(name string) bool {
	if name == "classes.dex" {
		return true
	}
	if !strings.HasPrefix(name, "classes") || !strings.HasSuffix(name, ".dex") {
		return false
	}
	digits := strings.TrimSuffix(strings.TrimPrefix(name, "classes"), ".dex")
	if digits == "" {
		return false
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

type registeredReachCallback struct {
	class     string
	methods   []string
	bridge    bool
	baseClass string
	register  string // concrete object identity is resolved separately when needed
}

func (c registeredReachCallback) matches(m *types.SmaliMethod) bool {
	if !c.bridge {
		return slices.Contains(c.methods, m.Name)
	}
	// For current Android targets only annotated public methods are exposed.
	// Registering an object does not expose every method of its class.
	if !m.Access.IsPublic() || m.IsConstructor() {
		return false
	}
	for _, line := range m.Body {
		if strings.HasPrefix(strings.TrimSpace(line), ".annotation") && strings.Contains(line, "Landroid/webkit/JavascriptInterface;") {
			return true
		}
	}
	return false
}

// registeredReachabilityCallbacks resolves callback receiver classes at known
// framework registrations. It tracks local object types only; unresolved
// interface fields and factory return types remain unknown. It deliberately
// avoids connecting every listener or every inner class in an application.
func registeredReachabilityCallbacks(m *types.SmaliMethod) map[int][]registeredReachCallback {
	out := map[int][]registeredReachCallback{}
	registers := map[string]string{}
	lastResult := ""
	for _, ins := range m.Instructions {
		line := strings.TrimSpace(ins.Raw)
		if strings.HasPrefix(line, "invoke-") {
			call, ok := parseCryptoInvoke(line)
			if !ok {
				lastResult = ""
				continue
			}
			owner := serviceClassDescriptor(call.classDesc)
			var callback registeredReachCallback
			argument := -1
			switch {
			case owner == "android/os/Handler" && (call.method == "post" || call.method == "postDelayed" || call.method == "postAtTime") && strings.Contains(call.raw, "(Ljava/lang/Runnable;"):
				argument, callback.methods = 1, []string{"run"}
			case owner == "android/webkit/WebView" && call.method == "addJavascriptInterface":
				argument, callback.bridge = 1, true
			case strings.HasPrefix(owner, "com/google/firebase/database/"):
				switch call.method {
				case "addValueEventListener", "addListenerForSingleValueEvent":
					argument, callback.methods = len(call.registers)-1, []string{"onDataChange", "onCancelled"}
				case "addChildEventListener":
					argument, callback.methods = len(call.registers)-1, []string{"onChildAdded", "onChildChanged", "onChildRemoved", "onChildMoved", "onCancelled"}
				}
			case owner == "com/google/android/gms/tasks/Task":
				switch call.method {
				case "addOnCompleteListener":
					argument, callback.methods = len(call.registers)-1, []string{"onComplete"}
				case "addOnSuccessListener":
					argument, callback.methods = len(call.registers)-1, []string{"onSuccess"}
				case "addOnFailureListener":
					argument, callback.methods = len(call.registers)-1, []string{"onFailure"}
				case "addOnCanceledListener":
					argument, callback.methods = len(call.registers)-1, []string{"onCanceled"}
				}
			case call.method == "execute" || call.method == "executeOnExecutor":
				if strings.Contains(call.raw, ")Landroid/os/AsyncTask;") && strings.Contains(call.raw, "[Ljava/lang/Object;") {
					argument, callback.methods = 0, []string{"doInBackground", "onPreExecute", "onPostExecute", "onProgressUpdate", "onCancelled"}
					callback.baseClass = "android/os/AsyncTask"
				}
			}
			if argument >= 0 && argument < len(call.registers) {
				callback.register = call.registers[argument]
				callback.class = registers[call.registers[argument]]
				// AsyncTask calls are often emitted against the concrete class.
				if callback.class == "" && argument == 0 && owner != "android/os/AsyncTask" {
					callback.class = owner
				}
				if callback.class != "" {
					out[ins.Line] = append(out[ins.Line], callback)
				}
			}
			lastResult = ""
			if end := strings.LastIndexByte(call.raw, ')'); end >= 0 {
				ret := strings.TrimSpace(call.raw[end+1:])
				if strings.HasPrefix(ret, "L") && strings.HasSuffix(ret, ";") {
					lastResult = ret
				}
			}
			continue
		}
		parts := strings.FieldsFunc(line, func(c rune) bool { return c == ' ' || c == '\t' || c == ',' })
		if len(parts) < 2 {
			lastResult = ""
			continue
		}
		op, dest := parts[0], parts[1]
		switch {
		case op == "new-instance" && len(parts) >= 3:
			registers[dest] = parts[2]
		case strings.HasPrefix(op, "move-result-object"):
			registers[dest] = lastResult
		case strings.HasPrefix(op, "move-object") && len(parts) >= 3:
			registers[dest] = registers[parts[2]]
		case (op == "iget-object" || op == "sget-object") && len(parts) >= 3:
			field := parts[len(parts)-1]
			if _, typ, ok := strings.Cut(field, ":"); ok {
				registers[dest] = typ
			} else {
				delete(registers, dest)
			}
		case op == "check-cast":
			// A cast to an interface must not discard a known concrete class.
		case strings.HasPrefix(op, "if-"), strings.HasPrefix(op, "goto"), strings.HasPrefix(op, "iput"), strings.HasPrefix(op, "sput"), strings.HasPrefix(op, "aput"), strings.HasPrefix(op, "return"), strings.HasPrefix(op, "throw"), strings.HasPrefix(op, "monitor"), strings.HasSuffix(op, "switch"):
			// These instructions do not write their first register operand.
		default:
			delete(registers, dest)
		}
		lastResult = ""
	}
	return out
}
