package networkrefs

import (
	"net"
	"regexp"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

var metadataRegister = regexp.MustCompile(`\b[vp][0-9]+\b`)

// SmaliMetadataAddressLines identifies bare quads used only in named metadata
// slots. SDK ownership and the appearance of a dotted version are insufficient.
// Unknown consumers retain the address, including mixed metadata/transport use.
func SmaliMetadataAddressLines(class *types.SmaliClass) map[int]string {
	result := map[int]string{}
	if class == nil {
		return result
	}
	versions := map[string]bool{}
	getters := map[string]bool{}
	for i := range class.Methods {
		method := &class.Methods[i]
		value := metadataConstantGetter(method)
		if value == "" {
			continue
		}
		seen, safe := isVersionDeclaration(method.Name), true
		for j := range class.Methods {
			caller := &class.Methods[j]
			for _, call := range caller.Invokes {
				if metadataClass(call.Class) != metadataClass(class.Name) || call.Method != method.Name || call.Params != "" || call.ReturnType != "Ljava/lang/String;" {
					continue
				}
				seen = true
				reg, line := metadataCallResult(caller, call.Line)
				safe = safe && reg != "" && metadataOnlyRegisterUses(caller, reg, line, 0)
			}
		}
		if seen && safe {
			versions[value], getters[method.FullSignature(class.Name)] = true, true
		}
	}
	for _, field := range class.Fields {
		if IsSmaliVersionField(class, field) {
			result[field.Line] = strings.Trim(field.Value, `"`)
		}
	}
	for i := range class.Methods {
		method := &class.Methods[i]
		// Some SDKs pass their version to initSDK and separately record the
		// same string under a metadata key. Learn values only from a proven
		// metadata-slot use, then transfer that classification to a duplicate
		// literal whose sole consumer is the SDK initializer.
		methodVersions := metadataVersionValues(method)
		for litIdx, literal := range method.StringConsts {
			address := strings.TrimPrefix(literal.Value, "GOOGLE:")
			if net.ParseIP(address).To4() == nil {
				continue
			}
			// JSON/metadata slot: the immediately preceding string
			// constant is the version key ("sdkVersion") consumed
			// together with this value (JSONObject.put patterns in
			// SDK telemetry), even when register reuse defeats the
			// stricter slot-call proof below. A later transport use
			// of the same register (InetAddress/Socket/URL) revokes
			// the classification — mixed use stays an IOC.
			if litIdx > 0 && IsVersionKeyLiteral(method.StringConsts[litIdx-1].Value) && !registerHasTransportUse(method, literal.Register, literal.Line) {
				result[literal.Line] = address
				continue
			}
			if getters[method.FullSignature(class.Name)] || metadataOnlyRegisterUses(method, literal.Register, literal.Line, 0) ||
				methodVersions[literal.Value] && monitorCrashInitSDKOnlyRegisterUses(method, literal.Register, literal.Line) {
				result[literal.Line] = address
				continue
			}
			// R8 may retain an unused private-final copy of the version in a
			// constructor. Suppress it only after the same value was proven in
			// a version slot and the field has no reads or other writes.
			if method.IsConstructor() && versions[literal.Value] {
				for _, store := range method.FieldAccesses {
					if store.Line <= literal.Line || !store.IsWrite || store.Register != literal.Register || metadataClass(store.Class) != metadataClass(class.Name) {
						continue
					}
					privateFinal, isolated := false, true
					for _, field := range class.Fields {
						if field.Name == store.Field && field.Access.IsPrivate() && field.Access.IsFinal() {
							privateFinal = true
						}
					}
					for _, other := range class.Methods {
						for _, access := range other.FieldAccesses {
							if metadataClass(access.Class) == metadataClass(class.Name) && access.Field == store.Field && (access.IsRead || access.Line != store.Line) {
								isolated = false
							}
						}
					}
					if privateFinal && isolated && metadataOnlyRegisterUses(method, literal.Register, literal.Line, store.Line) {
						result[literal.Line] = literal.Value
					}
				}
			}
		}
	}
	return result
}

func registerHasTransportUse(method *types.SmaliMethod, register string, afterLine int) bool {
	if register == "" {
		return true // unknown register: fail closed (keep the IOC)
	}
	for _, call := range method.Invokes {
		if call.Line <= afterLine {
			continue
		}
		used := false
		for _, reg := range call.Registers {
			if reg == register {
				used = true
			}
		}
		if !used {
			continue
		}
		target := strings.ToLower(metadataClass(call.Class) + "." + call.Method)
		if strings.Contains(target, "socket") || strings.Contains(target, "inetaddress") ||
			strings.Contains(target, "openconnection") || strings.Contains(target, "url") {
			return true
		}
	}
	return false
}

func metadataVersionValues(method *types.SmaliMethod) map[string]bool {
	values := map[string]bool{}
	if method == nil {
		return values
	}
	for _, call := range method.Invokes {
		if len(call.Registers) != 3 || !metadataSlotCall(method, call) {
			continue
		}
		register := call.Registers[2]
		for _, literal := range method.StringConsts {
			if literal.Register == register && literal.Line < call.Line {
				address := strings.TrimPrefix(literal.Value, "GOOGLE:")
				if net.ParseIP(address).To4() != nil {
					values[literal.Value] = true
				}
			}
		}
	}
	return values
}

func monitorCrashInitSDKOnlyRegisterUses(method *types.SmaliMethod, register string, after int) bool {
	if register == "" || len(method.Instructions) == 0 {
		return false
	}
	seen := false
	for _, instruction := range method.Instructions {
		if instruction.Line <= after {
			continue
		}
		if strings.HasPrefix(instruction.Opcode, "invoke-") {
			for _, call := range method.Invokes {
				if call.Line != instruction.Line {
					continue
				}
				for _, reg := range call.Registers {
					if reg != register {
						continue
					}
					if !(metadataClass(call.Class) == "com.apm.insight.MonitorCrash" && call.Method == "initSDK") && !metadataSlotCall(method, call) {
						return false
					}
					seen = true
				}
			}
			continue
		}
		if instruction.Opcode == "const-string" {
			continue
		}
		regs := metadataRegister.FindAllString(strings.SplitN(instruction.Raw, "\"", 2)[0], -1)
		for index, reg := range regs {
			if reg != register {
				continue
			}
			if index == 0 && (strings.HasPrefix(instruction.Opcode, "move-result") || strings.HasPrefix(instruction.Opcode, "const") || strings.HasPrefix(instruction.Opcode, "new-") || strings.HasPrefix(instruction.Opcode, "iget") || strings.HasPrefix(instruction.Opcode, "sget")) {
				return seen
			}
			return false
		}
	}
	return seen
}

// MarkSmaliMetadataAddresses preserves this classification before slimming
// drops method instructions that are required to infer it.
func MarkSmaliMetadataAddresses(class *types.SmaliClass) {
	if class == nil {
		return
	}
	lines := SmaliMetadataAddressLines(class)
	for i := range class.Methods {
		for j := range class.Methods[i].StringConsts {
			literal := &class.Methods[i].StringConsts[j]
			if address, ok := lines[literal.Line]; ok && address != "" && address == strings.TrimPrefix(literal.Value, "GOOGLE:") {
				literal.Flags |= types.StringFlagMetadataAddress
			}
		}
	}
}

// IsSmaliVersionField keeps named version declarations out of the address
// inventory only while the class has no read that could use one as an endpoint.
func IsSmaliVersionField(class *types.SmaliClass, field types.SmaliField) bool {
	if class == nil || !IsDeclaredVersionAddress(field.Name, strings.Trim(field.Value, `"`)) {
		return false
	}
	for _, method := range class.Methods {
		for _, access := range method.FieldAccesses {
			if access.Field != field.Name || metadataClass(access.Class) != metadataClass(class.Name) {
				continue
			}
			// Reads confined to a version-named getter (the usual
			// SDK_VERSION accessor) do not turn the declaration into
			// endpoint evidence. Any other consumer keeps the quad.
			if isVersionDeclaration(method.Name) {
				continue
			}
			return false
		}
	}
	return true
}

func metadataClass(name string) string {
	return strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(name, "L"), ";"), "/", ".")
}

func metadataConstantGetter(method *types.SmaliMethod) string {
	if method.Params != "" || method.ReturnType != "Ljava/lang/String;" || len(method.Instructions) == 0 || len(method.StringConsts) == 0 || len(method.FieldAccesses) != 0 || len(method.Returns) != 1 || len(method.TryCatches) != 0 {
		return ""
	}
	value, register := "", ""
	for _, literal := range method.StringConsts {
		if literal.Value == "" {
			continue
		}
		if net.ParseIP(literal.Value).To4() == nil || value != "" && value != literal.Value || register != "" && register != literal.Register {
			return ""
		}
		value, register = literal.Value, literal.Register
	}
	if value == "" || method.Returns[0].Register != register {
		return ""
	}
	for _, call := range method.Invokes {
		if metadataClass(call.Class) != "android.text.TextUtils" || call.Method != "isEmpty" || call.Params != "Ljava/lang/CharSequence;" || len(call.Registers) != 1 || call.Registers[0] != register {
			return ""
		}
	}
	for _, instruction := range method.Instructions {
		switch {
		case instruction.Opcode == "const-string", instruction.Opcode == "move-result", instruction.Opcode == "return-object", strings.HasPrefix(instruction.Opcode, "if-"), strings.HasPrefix(instruction.Opcode, "goto"), strings.HasPrefix(instruction.Opcode, "invoke-"):
		default:
			return ""
		}
	}
	return value
}

func metadataCallResult(method *types.SmaliMethod, line int) (string, int) {
	for _, instruction := range method.Instructions {
		if instruction.Line > line {
			if instruction.Opcode != "move-result-object" {
				return "", 0
			}
			regs := metadataRegister.FindAllString(instruction.Raw, -1)
			if len(regs) == 1 {
				return regs[0], instruction.Line
			}
			return "", 0
		}
	}
	return "", 0
}

func metadataOnlyRegisterUses(method *types.SmaliMethod, register string, after, allowedStore int) bool {
	if register == "" || len(method.Instructions) == 0 {
		return false
	}
	seen, branched := false, false
	for _, instruction := range method.Instructions {
		if instruction.Line <= after {
			continue
		}
		if strings.HasPrefix(instruction.Opcode, "if-") || strings.HasPrefix(instruction.Opcode, "goto") || strings.Contains(instruction.Opcode, "switch") {
			branched = true
		}
		if strings.HasPrefix(instruction.Opcode, "invoke-") {
			for _, call := range method.Invokes {
				if call.Line != instruction.Line {
					continue
				}
				for index, reg := range call.Registers {
					if reg == register {
						mediation := index == 1 && len(call.Registers) == 2 && metadataClass(call.Class) == "com.facebook.ads.AudienceNetworkAds$InitSettingsBuilder" && call.Method == "withMediationService" && call.Params == "Ljava/lang/String;" && call.ReturnType == "Lcom/facebook/ads/AudienceNetworkAds$InitSettingsBuilder;"
						if !mediation && (index != 2 || !metadataSlotCall(method, call)) {
							return false
						}
						seen = true
					}
				}
			}
			continue
		}
		if instruction.Line == allowedStore {
			seen = true
			continue
		}
		// String alternatives on different branches share a register in R8.
		// Keep checking every consumer of that register rather than treating
		// a later const-string as proof that the earlier value is dead.
		if instruction.Opcode == "const-string" {
			continue
		}
		regs := metadataRegister.FindAllString(strings.SplitN(instruction.Raw, "\"", 2)[0], -1)
		for index, reg := range regs {
			if reg != register {
				continue
			}
			if index == 0 && (strings.HasPrefix(instruction.Opcode, "move-result") || strings.HasPrefix(instruction.Opcode, "const") || strings.HasPrefix(instruction.Opcode, "new-") || strings.HasPrefix(instruction.Opcode, "iget") || strings.HasPrefix(instruction.Opcode, "sget")) {
				return seen && !branched
			}
			return false
		}
	}
	return seen
}

func metadataSlotCall(method *types.SmaliMethod, call types.Invoke) bool {
	if len(call.Registers) != 3 {
		return false
	}
	key, keyLine := "", 0
	// Both supported shapes pass an immediately declared metadata key.
	for _, literal := range method.StringConsts {
		if literal.Register == call.Registers[1] && literal.Line < call.Line && literal.Line > call.Line-4 {
			key, keyLine = literal.Value, literal.Line
		}
	}
	for _, instruction := range method.Instructions {
		if instruction.Line <= keyLine || instruction.Line >= call.Line || strings.HasPrefix(instruction.Opcode, "invoke-") || strings.HasPrefix(instruction.Opcode, "if-") {
			continue
		}
		regs := metadataRegister.FindAllString(instruction.Raw, -1)
		if len(regs) > 0 && regs[0] == call.Registers[1] {
			return false
		}
	}
	for _, label := range method.Labels {
		if label.Line > keyLine && label.Line < call.Line {
			return false
		}
	}
	if key == "@gw_adnetstatus@" {
		return call.Type == types.InvokeStatic && call.Params == "Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;" && call.ReturnType == "Ljava/lang/String;"
	}
	if isMetadataVersionKey(key) {
		return call.Method == "addTags" && call.Params == "Ljava/lang/String;Ljava/lang/String;" &&
			strings.HasSuffix(metadataClass(call.Class), ".MonitorCrash") &&
			call.ReturnType == metadataClassDescriptor(call.Class)
	}
	return metadataClass(call.Class) == "org.json.JSONObject" && call.Method == "put" && call.Params == "Ljava/lang/String;Ljava/lang/Object;" && isVersionDeclaration(strings.TrimPrefix(key, "ad_"))
}

func isMetadataVersionKey(key string) bool {
	key = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(key), "_", ""))
	switch key {
	case "sdkversion", "adapterversion", "libraryversion", "buildversion", "version":
		return true
	default:
		return false
	}
}

func metadataClassDescriptor(class string) string {
	class = strings.TrimSpace(class)
	if strings.HasPrefix(class, "L") && strings.HasSuffix(class, ";") {
		return class
	}
	return "L" + strings.ReplaceAll(class, ".", "/") + ";"
}
