package pipeline

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// These are bounded static correlations. A library name, alias declaration or
// audio filename alone never establishes misuse of the corresponding feature.
func androidControlTechniqueFindings(result *types.AnalysisResult) []finding.Finding {
	if result == nil {
		return nil
	}
	var out []finding.Finding
	out = append(out, androidControlRATFindings(result)...)
	out = append(out, androidRATCapabilityFindings(result)...)
	out = append(out, androidNativeADBGrantFindings(result)...)
	add := func(rule, title, description, severity string, kind finding.Kind, evidence ...bankingWitness) {
		if len(evidence) == 0 {
			return
		}
		item := finding.FromLegacy(finding.LegacyInput{RuleID: rule, Detector: "android_control_correlation", Kind: kind,
			Category: string(types.CategoryBankingThreat), Title: title, Description: description, Severity: severity,
			Confidence: .85, EvidenceType: "static_call_chain", Evidence: evidence[0].value, Location: evidence[0].location})
		for _, witness := range evidence[1:] {
			item.Evidence = append(item.Evidence, finding.NewEvidence("static_call_chain", "Supporting call or declaration", witness.value, witness.location))
			if !slices.Contains(item.Locations, witness.location) {
				item.Locations = append(item.Locations, witness.location)
			}
		}
		status := "heuristic"
		if kind == finding.KindInventory {
			status = "observation"
		}
		item.Explanation = &finding.Explanation{Status: status, Summary: description,
			Limitations: []string{"Static call sites establish available code paths, not successful execution, permission grants, user consent or the outcome on a particular Android version."}}
		out = append(out, item)
	}
	aliases := controlActivityAliases(result)
	owners := recoveredManifestOwners(result)
	var biometric, credential []bankingWitness
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || file.IsLibrary || !file.IsAppCode || file.SmaliClass == nil || file.SmaliClass.IsLibrary || !bankingOuterFile(result, path, file, owners) {
			continue
		}
		class := file.SmaliClass
		var gestures, lockUI, disabler, reads []bankingWitness
		repeatedGestures := false
		for _, method := range class.Methods {
			loc := finding.Location{File: path, Class: class.Name, Method: method.Name, Line: method.LineStart}
			witness := func(call types.Invoke) bankingWitness {
				l := loc
				l.Line = call.Line
				return bankingWitness{l, call.FullSignature()}
			}
			var spake, tls, adb []bankingWitness
			for _, value := range method.StringConsts {
				l := loc
				l.Line = value.Line
				lower := strings.ToLower(value.Value)
				if controlLockUI(lower) {
					lockUI = append(lockUI, bankingWitness{l, value.Value})
				}
				if value.Value == "adb pair client\x00" || value.Value == "adb pair server\x00" || value.Value == "adb pairing_auth aes-128-gcm key" || value.Value == `adb pair client\u0000` || value.Value == `adb pair server\u0000` {
					adb = append(adb, bankingWitness{l, value.Value})
				}
			}
			for _, call := range method.Invokes {
				c := serviceClassDescriptor(call.Class)
				switch {
				case c == "android/accessibilityservice/AccessibilityService" && call.Method == "dispatchGesture":
					gestures = append(gestures, witness(call))
					repeatedGestures = repeatedGestures || controlRepeatedGestureMethod(method)
				case strings.Contains(c, "BiometricDisabler$disableBiometric") && call.Method == "<init>":
					disabler = append(disabler, witness(call))
				case c == "android/view/accessibility/AccessibilityNodeInfo" && call.Method == "getText":
					reads = append(reads, witness(call))
				case c == "io/github/muntashirakon/crypto/spake2/Spake2Context" && call.Method == "<init>":
					spake = append(spake, witness(call))
				case c == "javax/net/ssl/SSLSocket" && call.Method == "startHandshake":
					tls = append(tls, witness(call))
				}
			}
			if len(spake) > 0 && len(tls) > 0 && len(adb) >= 2 {
				ev := append(append(spake, tls...), adb...)
				for _, native := range result.ArtifactFindings {
					if slices.Contains(native.Stages, "native-id: spake2-component") {
						ev = append(ev, bankingWitness{finding.Location{File: native.Path}, native.Reason})
						break
					}
				}
				severity, kind := "info", finding.KindInventory
				description := "One app method creates a SPAKE2 context, performs a TLS handshake and supplies ADB pairing protocol identities. This links the cryptographic component to Wireless Debugging pairing; it does not establish an unauthorized pairing or a granted ADB session."
				if accessibilityEvidence := controlMethodAccessibilityEvidence(result, class.Name, method); len(accessibilityEvidence) > 0 {
					severity, kind = "high", finding.KindMalware
					description = "A call path to an app method that creates a SPAKE2 context, performs a TLS handshake and supplies ADB pairing protocol identities passes through app code that also reads and acts on AccessibilityService nodes. This links automated accessibility control to Wireless Debugging pairing; successful unauthorized pairing, a granted ADB session and runtime execution are not established."
					ev = append(ev, accessibilityEvidence...)
				}
				add("android.control.wireless_adb_spake2_tls_pairing", "On-device wireless ADB pairing via SPAKE2 and TLS", description, severity, kind, ev...)
			}
			if ev, launcher := controlAliasSwitchEvidence(method, path, class.Name, aliases); len(ev) > 0 {
				if data, e := readControlAsset(result, "assets/launcher_icon_entries.json", 1<<20); e == nil && json.Valid(data) {
					ev = append(ev, bankingWitness{finding.Location{File: "assets/launcher_icon_entries.json"}, "Bundled icon entry configuration; runtime selection unresolved"})
				}
				if launcher {
					add("android.evasion.launcher_alias_switching", "Dynamic launcher icon and alias switching", "App code constructs a ComponentName for a declared launcher activity-alias and supplies it with a resolved enable/disable state to PackageManager.setComponentEnabledSetting. Multiple launcher aliases are declared. Alternate icons are also legitimate; runtime selection and masquerading intent remain unverified.", "info", finding.KindInventory, ev...)
				} else {
					severity, kind := "info", finding.KindInventory
					description := "App code constructs a ComponentName for a declared MAIN activity-alias and supplies it with a resolved enable/disable state to PackageManager.setComponentEnabledSetting; that method also references declared aliases with alternate icons or labels. The resolved switch does not establish switching between multiple standard LAUNCHER entries. Alias identity switching is available, but visibility in the launcher, successful icon changes and malicious masquerading are not established."
					if masquerade, ok := controlAliasMasqueradeEvidence(aliases, ev); ok {
						severity, kind = "high", finding.KindMalware
						description = "App code switches among a large set of MAIN activity-alias identities, including an invisible/decoy label, through PackageManager.setComponentEnabledSetting. This supports an identity-masquerading capability; launcher visibility, successful icon changes and runtime intent are not established."
						ev = append(ev, *masquerade)
					}
					add("android.evasion.activity_alias_identity_switching", "Activity-alias icon / identity switching; launcher role unresolved", description, severity, kind, ev...)
				}
			}
			if audio, ev := controlSilentPlayback(method, path, class.Name); audio != "" {
				asset := "assets/" + filepath.Base(audio)
				if data, e := readControlAsset(result, asset, 1<<20); e == nil && controlSilentPCM(data) {
					ev = append(ev, bankingWitness{finding.Location{File: asset}, "PCM data chunk contains digital silence"})
					add("android.persistence.silent_audio_keepalive", "Looping silent audio for background execution", "One straight-line app path sets a MediaPlayer data source to a verified silent asset's name, sets looping=true, then starts that same player. This is a possible silent-audio keep-alive path; resolution of the named source to the bundled asset and successful background playback remain unverified.", "info", finding.KindInventory, ev...)
				}
			}
		}
		if repeatedGestures && len(gestures) > 0 && len(lockUI) > 0 && len(disabler) > 0 {
			biometric = append(biometric, disabler[0], gestures[0], lockUI[0])
		}
		if len(reads) > 0 && len(lockUI) > 0 {
			credential = append(credential, reads[0], lockUI[0])
		}
		out = append(out, controlGuardianFindings(result, path, file)...)
		out = append(out, controlRemoteNativeDownloadFindings(path, class)...)
	}
	if len(biometric) > 0 && len(credential) > 0 {
		add("android.collection.biometric_lockout_credential_capture", "Biometric lockout attempt and lockscreen credential access", "App code constructs the biometric-disable workflow, dispatches accessibility gestures in a bounded retry loop, references system lockscreen controls, and separately reads password/lockscreen accessibility nodes. This combination supports a biometric-lockout/credential-capture technique for review. The listed paths are correlated within the outer app; completed biometric lockout and a source-to-exfiltration flow are not proven.", "high", finding.KindMalware, append(biometric, credential...)...)
	} else if len(biometric) > 0 {
		add("android.control.biometric_lockout_gesture_retry", "Biometric lockout attempt / lockscreen gesture retry", "App code constructs the biometric-disable workflow and dispatches accessibility gestures in a bounded retry loop while referencing system lockscreen controls. This supports a lockscreen gesture retry/biometric lockout attempt for review; completed biometric lockout and credential reading are not established.", "info", finding.KindInventory, biometric...)
	}
	linkedAudio := false
	for _, item := range out {
		linkedAudio = linkedAudio || item.RuleID == "android.persistence.silent_audio_keepalive"
	}
	if !linkedAudio {
		for _, asset := range []string{"assets/silence.ogg", "assets/silence.wav"} {
			if data, err := readControlAsset(result, asset, 1<<20); err == nil && controlSilentPCM(data) {
				add("android.asset.silent_pcm_audio", "Silent PCM audio asset; playback use unresolved", "The bundled audio contains digital silence. A linked playback-and-looping call path was not established, so a silent-audio persistence technique is not asserted.", "info", finding.KindInventory, bankingWitness{finding.Location{File: asset}, "Uncompressed PCM data chunk verified as digital silence"})
			}
		}
	}
	return finding.Dedupe(out)
}

// controlMethodAccessibilityEvidence requires a bounded call-graph path from
// the capability method to app code that both obtains accessibility nodes and
// invokes an action on them. Static API co-occurrence without a caller path is
// not enough to promote a dual-use SPAKE2 pairing primitive.
func controlMethodAccessibilityEvidence(result *types.AnalysisResult, className string, method types.SmaliMethod) []bankingWitness {
	if result == nil || result.CallGraph == nil || len(result.CallGraph.Nodes) == 0 {
		return nil
	}
	target := controlMethodFullName(className, method)
	if result.CallGraph.Nodes[target] == nil {
		return nil
	}
	type queued struct {
		name  string
		depth int
	}
	queue := []queued{{name: target}}
	visited := map[string]bool{target: true}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if current.depth >= 6 {
			continue
		}
		node := result.CallGraph.Nodes[current.name]
		if node == nil {
			continue
		}
		for _, callerName := range node.CalledBy {
			if visited[callerName] {
				continue
			}
			visited[callerName] = true
			callerNode := result.CallGraph.Nodes[callerName]
			if callerNode != nil {
				if witnesses := controlAccessibilityCallerEvidence(result, callerNode); len(witnesses) > 0 {
					return witnesses
				}
			}
			queue = append(queue, queued{name: callerName, depth: current.depth + 1})
		}
	}
	return nil
}

func controlMethodFullName(className string, method types.SmaliMethod) string {
	class := serviceClassDescriptor(className)
	if strings.HasPrefix(className, "L") && strings.HasSuffix(className, ";") {
		class = strings.TrimSuffix(strings.TrimPrefix(className, "L"), ";")
	}
	return "L" + strings.Trim(class, "/") + ";->" + method.Name + "(" + method.Params + ")" + method.ReturnType
}

func controlAccessibilityCallerEvidence(result *types.AnalysisResult, node *types.MethodNode) []bankingWitness {
	if node == nil {
		return nil
	}
	className := serviceClassDescriptor(node.Class)
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || file.IsLibrary || !file.IsAppCode || file.SmaliClass == nil || serviceClassDescriptor(file.SmaliClass.Name) != className {
			continue
		}
		for _, method := range file.SmaliClass.Methods {
			if method.Name != node.Method || controlMethodFullName(file.SmaliClass.Name, method) != node.FullName {
				continue
			}
			var read, act *bankingWitness
			for _, call := range method.Invokes {
				owner := serviceClassDescriptor(call.Class)
				loc := finding.Location{File: path, Class: file.SmaliClass.Name, Method: method.Name, Line: call.Line}
				if owner == "android/accessibilityservice/AccessibilityService" && (call.Method == "getRootInActiveWindow" || call.Method == "getWindows") {
					w := bankingWitness{loc, call.FullSignature()}
					read = &w
				}
				if owner == "android/view/accessibility/AccessibilityNodeInfo" && call.Method == "performAction" {
					w := bankingWitness{loc, call.FullSignature()}
					act = &w
				}
			}
			if read != nil && act != nil {
				return []bankingWitness{*read, *act}
			}
		}
	}
	return nil
}

func controlAliasMasqueradeEvidence(aliases []controlActivityAlias, evidence []bankingWitness) (*bankingWitness, bool) {
	if len(aliases) < 8 || len(evidence) == 0 {
		return nil, false
	}
	for _, alias := range aliases {
		if alias.launcher {
			return nil, false
		}
	}
	const marker = "resolved activity-alias="
	value := evidence[0].value
	start := strings.Index(value, marker)
	if start < 0 {
		return nil, false
	}
	start += len(marker)
	end := strings.IndexAny(value[start:], ",; ")
	if end >= 0 {
		value = value[start : start+end]
	} else {
		value = value[start:]
	}
	var switched controlActivityAlias
	for _, alias := range aliases {
		if alias.name == value {
			switched = alias
			break
		}
	}
	if switched.name == "" {
		return nil, false
	}
	for _, alias := range aliases {
		if alias.label == "" || !controlInvisibleChromeLabel(alias.label) {
			continue
		}
		w := bankingWitness{finding.Location{File: "AndroidManifest.xml"}, fmt.Sprintf("%d MAIN activity aliases, none with standard LAUNCHER category; app code resolves a component switch for %s, and the alias set includes an invisibly padded Chrome-like label %q on %s", len(aliases), switched.name, alias.label, alias.name)}
		return &w, true
	}
	return nil, false
}

func controlInvisibleChromeLabel(label string) bool {
	var normalized strings.Builder
	invisible := false
	for _, r := range label {
		if unicode.IsSpace(r) || unicode.Is(unicode.Zs, r) || unicode.Is(unicode.Cf, r) || r == '\u2800' {
			invisible = true
			continue
		}
		normalized.WriteRune(r)
	}
	return invisible && strings.EqualFold(strings.TrimSpace(normalized.String()), "chrome")
}

func controlRepeatedGestureMethod(method types.SmaliMethod) bool {
	branch, loop, count := false, false, false
	for _, raw := range method.Body {
		line := strings.TrimSpace(raw)
		branch = branch || strings.HasPrefix(line, "if-ge") || strings.HasPrefix(line, "if-lt")
		loop = loop || strings.HasPrefix(line, "goto")
		if strings.HasPrefix(line, "const/") || strings.HasPrefix(line, "const ") {
			if n, ok := parseSmaliIntOperand(line); ok && n >= 5 && n <= 100 {
				count = true
			}
		}
	}
	return branch && loop && count
}

type controlLiterals struct {
	ints    map[string]int64
	strings map[string]string
}

func newControlLiterals() controlLiterals {
	return controlLiterals{ints: map[string]int64{}, strings: map[string]string{}}
}

func controlBlockBoundary(line string) bool {
	return strings.HasPrefix(line, ":") || strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") || strings.Contains(line, "switch") || strings.HasPrefix(line, "return") || strings.HasPrefix(line, "throw")
}

// Only straight-line literals and register moves are proven. Unsupported
// writes remove stale values, and a control-flow boundary removes all values.
func (state controlLiterals) step(line string) {
	if controlBlockBoundary(line) {
		clear(state.ints)
		clear(state.strings)
		return
	}
	if strings.HasPrefix(line, ".") || line == "" {
		return
	}
	dest := parseDestRegister(line)
	if dest == "" {
		return
	}
	if strings.HasPrefix(line, "move") && !strings.HasPrefix(line, "move-result") && !strings.HasPrefix(line, "move-exception") {
		parts := strings.Fields(strings.ReplaceAll(line, ",", " "))
		if len(parts) == 3 {
			i, iok := state.ints[parts[2]]
			s, sok := state.strings[parts[2]]
			delete(state.ints, dest)
			delete(state.strings, dest)
			if iok {
				state.ints[dest] = i
			}
			if sok {
				state.strings[dest] = s
			}
			return
		}
	}
	delete(state.ints, dest)
	delete(state.strings, dest)
	if strings.HasPrefix(line, "const-string") {
		if reg, value, ok := parseConstStringLine(line); ok {
			state.strings[reg] = value
		}
		return
	}
	if strings.HasPrefix(line, "const") && !strings.HasPrefix(line, "const-wide") {
		if value, ok := parseSmaliIntOperand(line); ok {
			state.ints[dest] = value
		}
	}
}

// A single forward pass keeps separate player identities and the latest loop
// state. Starting a different player or setting looping=false cannot borrow a
// preceding true call. Unsupported player mutations invalidate the evidence.
func controlSilentPlayback(method types.SmaliMethod, path, class string) (string, []bankingWitness) {
	type playerState struct {
		source               string
		loop                 bool
		dataSource, loopCall bankingWitness
	}
	players := map[string]*playerState{}
	invalidatePlayer := func(register string) {
		if player := players[register]; player != nil {
			*player = playerState{}
		}
		delete(players, register)
	}
	literals := newControlLiterals()
	for index, raw := range method.Body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if controlBlockBoundary(line) {
			clear(players)
			literals.step(line)
			continue
		}
		if strings.HasPrefix(line, "invoke-") {
			call, ok := parseCryptoInvoke(line)
			if !ok {
				clear(players)
				continue
			}
			if len(call.registers) == 0 {
				continue
			}
			receiver := call.registers[0]
			if serviceClassDescriptor(call.classDesc) != "android/media/MediaPlayer" {
				for _, register := range call.registers {
					invalidatePlayer(register)
				}
				continue
			}
			w := bankingWitness{finding.Location{File: path, Class: class, Method: method.Name, Line: method.LineStart + index}, call.raw}
			switch call.method {
			case "setDataSource":
				previous := players[receiver]
				invalidatePlayer(receiver)
				if !strings.HasSuffix(call.raw, "->setDataSource(Ljava/lang/String;)V") || len(call.registers) != 2 {
					continue
				}
				source := literals.strings[call.registers[1]]
				if !strings.EqualFold(filepath.Base(source), "silence.ogg") && !strings.EqualFold(filepath.Base(source), "silence.wav") {
					continue
				}
				if previous == nil {
					previous = &playerState{}
				}
				*previous = playerState{source: source, dataSource: w}
				players[receiver] = previous
			case "setLooping":
				if player := players[receiver]; player != nil {
					player.loop = len(call.registers) == 2 && strings.HasSuffix(call.raw, "->setLooping(Z)V") && literals.ints[call.registers[1]] == 1
					player.loopCall = w
				}
			case "start":
				if player := players[receiver]; player != nil && player.loop && len(call.registers) == 1 && strings.HasSuffix(call.raw, "->start()V") {
					return player.source, []bankingWitness{player.dataSource, player.loopCall, w}
				}
			case "prepare", "prepareAsync", "setAudioStreamType", "setAudioAttributes", "setVolume", "setWakeMode":
				// These calls do not change the data source or loop state.
			default:
				invalidatePlayer(receiver)
			}
			continue
		}
		if !strings.HasPrefix(line, ".") && line != "" {
			dest := parseDestRegister(line)
			if strings.HasPrefix(line, "move-object") && !strings.HasPrefix(line, "move-result") {
				parts := strings.Fields(strings.ReplaceAll(line, ",", " "))
				if len(parts) == 3 {
					player := players[parts[2]]
					delete(players, dest)
					if player != nil {
						players[dest] = player
					}
				} else {
					delete(players, dest)
				}
			} else if dest != "" {
				delete(players, dest)
			}
		}
		literals.step(line)
	}
	return "", nil
}

func controlStringArgument(method types.SmaliMethod, call types.Invoke, index int) (string, bool) {
	if call.Line <= 0 || len(call.Registers) <= index {
		return "", false
	}
	literals := newControlLiterals()
	for offset, raw := range method.Body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if strings.HasPrefix(line, "invoke-") {
			inv, ok := parseCryptoInvoke(line)
			if method.LineStart+offset == call.Line && ok && serviceClassDescriptor(inv.classDesc) == serviceClassDescriptor(call.Class) && inv.method == call.Method && slices.Equal(inv.registers, call.Registers) && strings.HasSuffix(inv.raw, "->"+call.Method+"("+call.Params+")"+call.ReturnType) {
				value, ok := literals.strings[call.Registers[index]]
				return value, ok
			}
			continue
		}
		literals.step(line)
	}
	return "", false
}

func controlLockUI(value string) bool {
	return (strings.Contains(value, "com.android.systemui:id/") || strings.Contains(value, "com.android.keyguard:id/") || strings.Contains(value, "com.android.settings:id/")) && (strings.Contains(value, "lockpattern") || strings.Contains(value, "pinentry") || strings.Contains(value, "passwordentry") || strings.Contains(value, "password_entry"))
}

func controlHasLiteral(method types.SmaliMethod, value string) bool {
	for _, s := range method.StringConsts {
		if s.Value == value {
			return true
		}
	}
	return false
}

type controlActivityAlias struct {
	name, icon, label string
	main, launcher    bool
}

func controlActivityAliases(result *types.AnalysisResult) []controlActivityAlias {
	for path, file := range result.Files {
		if file == nil || file.XMLData == nil || file.XMLData.ManifestSourceTruncated || canonicalArtifactPath(result.TargetDir, path) != "AndroidManifest.xml" {
			continue
		}
		var m struct {
			Package string `xml:"package,attr"`
			App     struct {
				Aliases []struct {
					Name    string `xml:"name,attr"`
					Icon    string `xml:"icon,attr"`
					Label   string `xml:"label,attr"`
					Filters []struct {
						Actions []struct {
							Name string `xml:"name,attr"`
						} `xml:"action"`
						Categories []struct {
							Name string `xml:"name,attr"`
						} `xml:"category"`
					} `xml:"intent-filter"`
				} `xml:"activity-alias"`
			} `xml:"application"`
		}
		if xml.Unmarshal([]byte(file.XMLData.ManifestSource), &m) != nil {
			continue
		}
		var out []controlActivityAlias
		for _, a := range m.App.Aliases {
			mainAction, launcher := false, false
			for _, f := range a.Filters {
				main, cat := false, false
				for _, x := range f.Actions {
					main = main || x.Name == manifestMainAction
				}
				for _, x := range f.Categories {
					cat = cat || x.Name == manifestLauncherCat
				}
				launcher = launcher || main && cat
				mainAction = mainAction || main
			}
			if mainAction {
				name := a.Name
				if strings.HasPrefix(name, ".") {
					name = m.Package + name
				} else if !strings.Contains(name, ".") {
					name = m.Package + "." + name
				}
				out = append(out, controlActivityAlias{name: name, icon: a.Icon, label: a.Label, main: true, launcher: launcher})
			}
		}
		return out
	}
	return nil
}

func readControlAsset(result *types.AnalysisResult, name string, limit int64) ([]byte, error) {
	if result.TargetDir == "" {
		return nil, fmt.Errorf("asset bytes unavailable")
	}
	return readEmbeddedCodeFile(filepath.Join(result.TargetDir, filepath.FromSlash(name)), limit)
}

// Only uncompressed 8/16-bit PCM is assessed. File extensions are irrelevant.
func controlSilentPCM(data []byte) bool {
	if len(data) < 44 || !bytes.Equal(data[:4], []byte("RIFF")) || !bytes.Equal(data[8:12], []byte("WAVE")) {
		return false
	}
	bits := uint16(0)
	var samples []byte
	for off := 12; off+8 <= len(data); {
		n := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		off += 8
		if n > len(data)-off {
			return false
		}
		switch string(data[off-8 : off-4]) {
		case "fmt ":
			if n < 16 || binary.LittleEndian.Uint16(data[off:off+2]) != 1 {
				return false
			}
			bits = binary.LittleEndian.Uint16(data[off+14 : off+16])
		case "data":
			samples = data[off : off+n]
		}
		off += n + (n & 1)
	}
	if len(samples) == 0 || bits != 8 && bits != 16 {
		return false
	}
	silence := byte(0)
	if bits == 8 {
		silence = 128
	}
	for _, b := range samples {
		if b != silence {
			return false
		}
	}
	return true
}

func controlGuardianFindings(result *types.AnalysisResult, path string, file *types.FileAnalysis) []finding.Finding {
	class := file.SmaliClass
	nativeMethods := map[string]bool{}
	for _, method := range class.Methods {
		if method.Access.IsNative() {
			nativeMethods[method.Name] = true
		}
	}
	var library string
	var load, init, callback *bankingWitness
	for _, m := range class.Methods {
		for _, c := range m.Invokes {
			w := bankingWitness{finding.Location{File: path, Class: class.Name, Method: m.Name, Line: c.Line}, c.FullSignature()}
			if serviceClassDescriptor(c.Class) == "java/lang/System" && c.Method == "loadLibrary" {
				if value, ok := controlStringArgument(m, c, 0); ok && value != "" && !strings.ContainsAny(value, "/\\") {
					library = value
					copy := w
					load = &copy
				}
			}
			if serviceClassDescriptor(c.Class) == serviceClassDescriptor(class.Name) && nativeMethods[c.Method] && strings.HasPrefix(c.Method, "nativeInit") {
				copy := w
				init = &copy
			}
			if m.Name == "onProcessDied" {
				copy := w
				callback = &copy
			}
		}
	}
	if load == nil || init == nil || callback == nil {
		return nil
	}
	for _, a := range result.ArtifactFindings {
		if filepath.Base(a.Path) != "lib"+library+".so" || !slices.Contains(a.Stages, "native-id: guardian-shadowhook-link") {
			continue
		}
		desc := "App code loads the guardian library by its resolved loadLibrary argument, calls its native initialization, and defines an onProcessDied callback containing the listed call. The ELF guardian imports shadowhook_init. This links Java initialization and a process-death callback with the guardian and hooking framework; service restart, the hook target and executed hook are not established by these call sites."
		item := finding.FromLegacy(finding.LegacyInput{RuleID: "android.persistence.native_guardian_shadowhook", Detector: "android_control_correlation", Kind: finding.KindInventory, Category: string(types.CategoryMalware), Title: "Native guardian initialization and callback linked to ShadowHook", Description: desc, Severity: "info", Confidence: .9, EvidenceType: "static_call_chain", Evidence: load.value, Location: load.location})
		for _, w := range []bankingWitness{*init, *callback, {finding.Location{File: a.Path}, a.Reason}} {
			item.Evidence = append(item.Evidence, finding.NewEvidence("static_call_chain", "Supporting call or native import", w.value, w.location))
			item.Locations = append(item.Locations, w.location)
		}
		item.Explanation = &finding.Explanation{Status: "observation", Summary: desc, Limitations: []string{"A native import establishes linkage, not a resolved or executed hook target."}}
		return []finding.Finding{item}
	}
	return nil
}

func hasAndroidControlTechniqueSources(file *types.FileAnalysis) bool {
	if file == nil || file.IsLibrary || !file.IsAppCode || file.SmaliClass == nil {
		return false
	}
	for _, m := range file.SmaliClass.Methods {
		for _, s := range m.StringConsts {
			if controlLockUI(strings.ToLower(s.Value)) {
				return true
			}
		}
		for _, c := range m.Invokes {
			owner := serviceClassDescriptor(c.Class)
			if owner == "android/media/projection/MediaProjection" || owner == "android/media/ImageReader" || owner == "android/accessibilityservice/AccessibilityService" && ratAccessibilityControlCall(c) {
				return true
			}
			if owner == "android/media/MediaPlayer" || owner == "android/content/pm/PackageManager" && c.Method == "setComponentEnabledSetting" || owner == "android/accessibilityservice/AccessibilityService" && c.Method == "dispatchGesture" || strings.Contains(owner, "Spake2Context") || strings.Contains(owner, "BiometricDisabler") || c.Method == "nativeInit0" || m.Name == "onProcessDied" {
				return true
			}
		}
	}
	return false
}
