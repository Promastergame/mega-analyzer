package pipeline

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Alias declarations establish identities, not launcher membership. In
// particular, MAIN without LAUNCHER must not be described as a launcher entry.
func controlAliasSwitchEvidence(method types.SmaliMethod, path, class string, aliases []controlActivityAlias) ([]bankingWitness, bool) {
	if len(aliases) < 2 {
		return nil, false
	}
	hasSwitch := false
	for _, call := range method.Invokes {
		if serviceClassDescriptor(call.Class) == "android/content/pm/PackageManager" && call.Method == "setComponentEnabledSetting" {
			hasSwitch = true
			break
		}
	}
	if !hasSwitch {
		return nil, false
	}
	declared := map[string]controlActivityAlias{}
	launchers, identityReference := 0, false
	text := strings.Join(method.Body, "\n")
	for _, alias := range aliases {
		declared[alias.name] = alias
		if alias.launcher {
			launchers++
		}
		if (alias.icon != "" || alias.label != "") && (controlHasLiteral(method, alias.name) || strings.Contains(text, "L"+strings.ReplaceAll(alias.name, ".", "/")+";")) {
			identityReference = true
		}
	}
	literals := newControlLiterals()
	classes, components := map[string]string{}, map[string]string{}
	for offset, raw := range method.Body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if controlBlockBoundary(line) {
			clear(classes)
			clear(components)
			literals.step(line)
			continue
		}
		loc := finding.Location{File: path, Class: class, Method: method.Name, Line: method.LineStart + offset}
		if strings.HasPrefix(line, "invoke-") {
			call, ok := parseCryptoInvoke(line)
			if !ok {
				clear(classes)
				clear(components)
				continue
			}
			owner := serviceClassDescriptor(call.classDesc)
			if owner == "android/content/ComponentName" && call.method == "<init>" && len(call.registers) == 3 {
				delete(components, call.registers[0])
				name := ""
				if strings.HasSuffix(call.raw, "-><init>(Landroid/content/Context;Ljava/lang/Class;)V") {
					name = classes[call.registers[2]]
				}
				if strings.HasSuffix(call.raw, "-><init>(Landroid/content/Context;Ljava/lang/String;)V") {
					name = literals.strings[call.registers[2]]
				}
				if _, ok := declared[name]; ok {
					components[call.registers[0]] = name
				}
			}
			if owner == "android/content/pm/PackageManager" && call.method == "setComponentEnabledSetting" && strings.HasSuffix(call.raw, "->setComponentEnabledSetting(Landroid/content/ComponentName;II)V") && len(call.registers) == 4 {
				name := components[call.registers[1]]
				state, known := literals.ints[call.registers[2]]
				alias, present := declared[name]
				if !present || !known || state != 1 && state != 2 {
					continue
				}
				launcher := alias.launcher && launchers > 1
				if !launcher && !identityReference {
					continue
				}
				ev := []bankingWitness{{loc, call.raw + fmt.Sprintf("; resolved activity-alias=%s, state=%d", name, state)}, {finding.Location{File: "AndroidManifest.xml"}, fmt.Sprintf("Declared MAIN activity-alias %s; standard LAUNCHER category=%t", name, alias.launcher)}}
				if !launcher {
					for _, alternative := range aliases {
						if alternative.icon == "" && alternative.label == "" {
							continue
						}
						ev = append(ev, bankingWitness{finding.Location{File: "AndroidManifest.xml"}, fmt.Sprintf("Alternate MAIN alias %s; icon=%q; label=%q; standard LAUNCHER category=%t", alternative.name, alternative.icon, alternative.label, alternative.launcher)})
						if len(ev) == 6 {
							break
						}
					}
				}
				return ev, launcher
			}
			continue
		}
		dest := parseDestRegister(line)
		if dest != "" {
			if strings.HasPrefix(line, "move-object") && !strings.HasPrefix(line, "move-result") {
				parts := strings.Fields(strings.ReplaceAll(line, ",", " "))
				if len(parts) == 3 {
					c, v := classes[parts[2]], components[parts[2]]
					delete(classes, dest)
					delete(components, dest)
					if c != "" {
						classes[dest] = c
					}
					if v != "" {
						components[dest] = v
					}
					literals.step(line)
					continue
				}
			}
			delete(classes, dest)
			delete(components, dest)
			if strings.HasPrefix(line, "const-class ") {
				parts := strings.Fields(strings.ReplaceAll(line, ",", " "))
				if len(parts) == 3 {
					classes[dest] = strings.ReplaceAll(serviceClassDescriptor(parts[2]), "/", ".")
				}
			}
		}
		literals.step(line)
	}
	return nil, false
}

func controlInvokeKey(call types.Invoke) string {
	return call.Method + "(" + call.Params + ")" + call.ReturnType
}
func controlMethodKey(m types.SmaliMethod) string {
	return m.Name + "(" + m.Params + ")" + m.ReturnType
}

func controlRemoteNativeDownloadFindings(path string, class *types.SmaliClass) []finding.Finding {
	if class == nil {
		return nil
	}
	owner := serviceClassDescriptor(class.Name)
	methods := map[string]*types.SmaliMethod{}
	for i := range class.Methods {
		methods[controlMethodKey(class.Methods[i])] = &class.Methods[i]
	}
	for _, stage := range class.Methods {
		for _, call := range stage.Invokes {
			if serviceClassDescriptor(call.Class) != owner || call.Params != "Ljava/lang/String;Ljava/lang/String;" {
				continue
			}
			download := methods[controlInvokeKey(call)]
			if download == nil {
				continue
			}
			target, known := controlStringArgument(stage, call, 2)
			if !known || !strings.HasPrefix(target, "/data/local/tmp/") || strings.ContainsAny(target, " \t\r\n;&|<>") || strings.Contains(target, "..") {
				continue
			}
			stream := controlNetworkFileCopyEvidence(path, class.Name, *download)
			if len(stream) == 0 {
				continue
			}
			var chmod *bankingWitness
			for _, command := range stage.Invokes {
				if command.Line <= call.Line || serviceClassDescriptor(command.Class) != owner || command.Params != "Ljava/lang/String;" || methods[controlInvokeKey(command)] == nil {
					continue
				}
				value, ok := controlStringArgument(stage, command, 1)
				fields := strings.Fields(value)
				if ok && len(fields) == 3 && fields[0] == "chmod" && slices.Contains([]string{"700", "755", "777", "+x", "u+x"}, fields[1]) && fields[2] == target {
					w := bankingWitness{finding.Location{File: path, Class: class.Name, Method: stage.Name, Line: command.Line}, command.FullSignature() + "; resolved argument=" + value}
					chmod = &w
					break
				}
			}
			if chmod == nil {
				continue
			}
			for _, source := range class.Methods {
				var edge *types.Invoke
				for i := range source.Invokes {
					c := &source.Invokes[i]
					if serviceClassDescriptor(c.Class) == owner && controlInvokeKey(*c) == controlMethodKey(stage) {
						edge = c
						break
					}
				}
				if edge == nil {
					continue
				}
				endpoint, directlyResolved := controlStringArgument(source, *edge, 1)
				endpointLocation := finding.Location{File: path, Class: class.Name, Method: source.Name, Line: edge.Line}
				if !directlyResolved {
					// Keep a class-local endpoint as a lower-confidence observation
					// when helper argument propagation is not statically resolved.
					// Multiple candidate URLs would make this association ambiguous.
					var candidate *types.StringConstant
					ambiguous := false
					for i := range class.Methods {
						for j := range class.Methods[i].StringConsts {
							literal := &class.Methods[i].StringConsts[j]
							u, err := url.Parse(literal.Value)
							if err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" {
								continue
							}
							if candidate != nil && candidate.Value != literal.Value {
								ambiguous = true
							}
							candidate = literal
						}
					}
					if candidate == nil || ambiguous {
						continue
					}
					endpoint = candidate.Value
					endpointLocation = finding.Location{File: path, Class: class.Name, Method: class.Methods[0].Name, Line: candidate.Line}
					for i := range class.Methods {
						for _, literal := range class.Methods[i].StringConsts {
							if literal.Value == candidate.Value {
								endpointLocation.Method, endpointLocation.Line = class.Methods[i].Name, literal.Line
								break
							}
						}
					}
				}
				u, err := url.Parse(endpoint)
				if err != nil || u.Hostname() == "" || u.Scheme != "https" && u.Scheme != "http" {
					continue
				}
				severity, kind, confidence, title, desc, status := "high", finding.KindMalware, .9, "Remote native executable download and staging", "An app method passes the listed HTTP endpoint directly to a same-class staging method. The staging call supplies a resolved /data/local/tmp destination to a network-stream/file-output routine and subsequently passes a chmod command for that same destination to an app helper. This is a high-risk remote executable download and staging capability. Static analysis does not establish successful chmod/launch, the downloaded ELF identity or runtime execution.", "heuristic"
				if !directlyResolved {
					// The staging behavior itself is still resolved: the same app
					// call chain writes a network stream to an executable path under
					// /data/local/tmp and applies chmod to that exact path. The
					// endpoint literal is corroborating context only; do not claim it
					// is the URL used by the helper when argument propagation is lost.
					confidence, title, desc = .82, "Remote native download and executable staging", "App code contains a resolved remote-stream-to-file chain targeting a /data/local/tmp path, followed by chmod on that same destination. This is a high-risk native payload staging capability. An HTTP endpoint occurs in the caller class, but its exact argument-level association with this helper is unresolved; the URL should not be attributed as the confirmed download source. Successful launch, payload identity and runtime execution are not established."
				}
				item := finding.FromLegacy(finding.LegacyInput{RuleID: "android.dropper.remote_native_payload_staging", Detector: "android_control_correlation", Kind: kind, Category: string(types.CategoryDynamicLoad), Title: title, Description: desc, Severity: severity, Confidence: confidence, EvidenceType: "static_call_chain", Evidence: endpoint, Location: endpointLocation})
				ev := []bankingWitness{{finding.Location{File: path, Class: class.Name, Method: stage.Name, Line: call.Line}, call.FullSignature() + "; resolved destination=" + target}, *chmod}
				ev = append(ev, stream...)
				for _, w := range ev {
					item.Evidence = append(item.Evidence, finding.NewEvidence("static_call_chain", "Download/staging call-site evidence", w.value, w.location))
					item.Locations = append(item.Locations, w.location)
				}
				limitations := []string{"Successful chmod/launch, downloaded ELF identity and runtime execution are not established."}
				if !directlyResolved {
					limitations = append(limitations, "The endpoint and staging chain share an app class, but URL-to-helper argument propagation is unresolved; do not attribute this exact URL to the staged file.")
				}
				item.Explanation = &finding.Explanation{Status: status, Summary: desc, Limitations: limitations}
				return []finding.Finding{item}
			}
		}
	}
	return nil
}

// The input and output passed to the same copy-shaped invocation must be the
// actual URLConnection result and FileOutputStream receiver, without register
// writes or branches in between. A pair of API names elsewhere is insufficient.
func controlNetworkFileCopyEvidence(path, class string, m types.SmaliMethod) []bankingWitness {
	streams, outputs := map[string]bankingWitness{}, map[string]bankingWitness{}
	var pending *bankingWitness
	for i, raw := range m.Body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if strings.HasPrefix(line, ":try_start_") || strings.HasPrefix(line, ":try_end_") || strings.HasPrefix(line, ".") || line == "" {
			continue
		}
		if controlBlockBoundary(line) {
			clear(streams)
			clear(outputs)
			pending = nil
			continue
		}
		loc := finding.Location{File: path, Class: class, Method: m.Name, Line: m.LineStart + i}
		if strings.HasPrefix(line, "invoke-") {
			c, ok := parseCryptoInvoke(line)
			pending = nil
			if !ok {
				clear(streams)
				clear(outputs)
				continue
			}
			owner := serviceClassDescriptor(c.classDesc)
			if (owner == "java/net/URLConnection" || owner == "java/net/HttpURLConnection" || owner == "javax/net/ssl/HttpsURLConnection") && strings.HasSuffix(c.raw, "->getInputStream()Ljava/io/InputStream;") {
				w := bankingWitness{loc, c.raw}
				pending = &w
			}
			if owner == "java/io/FileOutputStream" && c.method == "<init>" && len(c.registers) >= 2 {
				outputs[c.registers[0]] = bankingWitness{loc, c.raw}
			}
			if strings.HasPrefix(c.opcode, "invoke-static") && strings.Contains(c.raw, "(Ljava/io/InputStream;Ljava/io/OutputStream;)") && len(c.registers) == 2 {
				input, iok := streams[c.registers[0]]
				output, ook := outputs[c.registers[1]]
				if iok && ook {
					return []bankingWitness{input, output, {loc, c.raw + "; receives URLConnection stream and FileOutputStream in the same straight-line path"}}
				}
			}
			continue
		}
		dest := parseDestRegister(line)
		if dest != "" {
			delete(streams, dest)
			delete(outputs, dest)
			if strings.HasPrefix(line, "move-result-object") && pending != nil {
				streams[dest] = *pending
			}
			pending = nil
		}
	}
	return nil
}
