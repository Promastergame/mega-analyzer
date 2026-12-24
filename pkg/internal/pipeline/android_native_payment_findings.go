package pipeline

import (
	"slices"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const nativePaymentSecretSubmissionRule = "android.phishing.native_payment_secret_submission"

type paymentRegisterValue struct {
	flags    int
	evidence []bankingWitness
	object   string
}

func paymentConstructorValues(call types.Invoke, values map[string]paymentRegisterValue, methods map[string]*bankingMethodNode) paymentRegisterValue {
	callee := methods[bankingInvokeTargetSignature(call)]
	var out paymentRegisterValue
	if callee == nil {
		return out
	}
	receiver := boundListenerRegister(callee.method, "p0")
	registers := map[string]paymentRegisterValue{}
	for index, argument := range call.Registers[1:] {
		registers[boundListenerRegister(callee.method, "p"+strconv.Itoa(index+1))] = values[argument]
	}
	stores := map[int]types.FieldAccess{}
	for _, field := range callee.method.FieldAccesses {
		if field.IsWrite {
			stores[field.Line] = field
		}
	}
	fields := map[string]paymentRegisterValue{}
	for offset, raw := range callee.method.Body {
		code := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		parts := strings.Fields(strings.ReplaceAll(code, ",", " "))
		if len(parts) == 0 {
			continue
		}
		if strings.HasPrefix(code, ".") {
			continue
		}
		if strings.HasPrefix(code, ":") || strings.HasPrefix(parts[0], "if-") || strings.HasPrefix(parts[0], "goto") || strings.Contains(parts[0], "switch") {
			return paymentRegisterValue{}
		}
		if strings.HasPrefix(parts[0], "invoke-") {
			if !strings.Contains(code, "Ljava/lang/Object;-><init>()V") && !strings.Contains(code, "Lkotlin/jvm/internal/Intrinsics;->checkNotNull") {
				return paymentRegisterValue{}
			}
			continue
		}
		if field, ok := stores[callee.method.LineStart+offset]; ok && boundListenerRegister(callee.method, field.Object) == receiver && serviceClassDescriptor(field.Class) == serviceClassDescriptor(call.Class) {
			fields[field.Field] = registers[boundListenerRegister(callee.method, field.Register)]
			continue
		}
		if len(parts) >= 3 && strings.HasPrefix(parts[0], "move-object") {
			registers[boundListenerRegister(callee.method, parts[1])] = registers[boundListenerRegister(callee.method, parts[2])]
			continue
		}
		if parts[0] == "check-cast" {
			continue
		}
		if dest := parseDestRegister(code); dest != "" {
			delete(registers, boundListenerRegister(callee.method, dest))
		}
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		value := fields[key]
		out.flags |= value.flags
		out.evidence = append(out.evidence, value.evidence...)
	}
	return out
}

// Recognize explicit model fields, rather than a generic method called getPin.
// UPI PINs and a card-number/CVV pair are payment authentication secrets.
func paymentGetterSecret(call types.Invoke, methods map[string]*bankingMethodNode) int {
	callee := methods[bankingInvokeTargetSignature(call)]
	if callee == nil || call.ReturnType != "Ljava/lang/String;" {
		return 0
	}
	reads := map[int]types.FieldAccess{}
	for _, field := range callee.method.FieldAccesses {
		if !field.IsRead || serviceClassDescriptor(field.Class) != serviceClassDescriptor(callee.class.Name) {
			continue
		}
		reads[field.Line] = field
	}
	registers := map[string]int{}
	for offset, raw := range callee.method.Body {
		code := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		parts := strings.Fields(strings.ReplaceAll(code, ",", " "))
		if len(parts) == 0 {
			continue
		}
		if strings.HasPrefix(code, ":") || strings.HasPrefix(parts[0], "if-") || strings.HasPrefix(parts[0], "goto") || strings.Contains(parts[0], "switch") || strings.HasPrefix(parts[0], "invoke-") {
			return 0
		}
		if field, ok := reads[callee.method.LineStart+offset]; ok {
			registers[boundListenerRegister(callee.method, field.Register)] = paymentSecretFieldFlags(field.Field)
			continue
		}
		if len(parts) >= 3 && strings.HasPrefix(parts[0], "move-object") {
			registers[boundListenerRegister(callee.method, parts[1])] = registers[boundListenerRegister(callee.method, parts[2])]
			continue
		}
		if len(parts) >= 2 && parts[0] == "return-object" {
			return registers[boundListenerRegister(callee.method, parts[1])]
		}
		if parts[0] == "check-cast" {
			continue
		}
		if dest := parseDestRegister(code); dest != "" {
			delete(registers, boundListenerRegister(callee.method, dest))
		}
	}
	return 0
}

func paymentSecretFieldFlags(field string) int {
	switch strings.ToLower(field) {
	case "upipin", "upipin1", "upipin2":
		return 1
	case "cardnumber":
		return 2
	case "cardcvv", "cvv":
		return 4
	}
	return 0
}

// This small straight-line recognizer binds secret getter results to a request
// constructor, follows move-object aliases and checks the actual Retrofit @Body
// argument. Branches and labels reset its register state; it does not guess
// across joins, field aliases or unrelated calls elsewhere in the APK.
func nativePaymentSecretSubmissionFindings(result *types.AnalysisResult) []finding.Finding {
	methods := bankingOuterMethods(result)
	var out []finding.Finding
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || file.SmaliClass == nil {
			continue
		}
		for index := range file.SmaliClass.Methods {
			method := &file.SmaliClass.Methods[index]
			if methods[bankingMethodTargetSignature(file.SmaliClass.Name, method)] == nil {
				continue
			}
			values := map[string]paymentRegisterValue{}
			calls := map[int]types.Invoke{}
			writes := map[int]types.FieldAccess{}
			for _, field := range method.FieldAccesses {
				if field.IsWrite {
					writes[field.Line] = field
				}
			}
			for _, call := range method.Invokes {
				calls[call.Line] = call
			}
			pending := paymentRegisterValue{}
			for offset, raw := range method.Body {
				line := method.LineStart + offset
				code := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
				parts := strings.Fields(strings.ReplaceAll(code, ",", " "))
				if len(parts) == 0 {
					continue
				}
				if strings.HasPrefix(code, ":") || strings.HasPrefix(parts[0], "if-") || strings.HasPrefix(parts[0], "goto") || strings.Contains(parts[0], "switch") {
					clear(values)
					pending = paymentRegisterValue{}
					continue
				}
				if call, ok := calls[line]; ok {
					call.Registers = bankingCallRegisters(call)
					call.Registers = slices.Clone(call.Registers)
					for i, reg := range call.Registers {
						call.Registers[i] = boundListenerRegister(method, reg)
					}
					loc := finding.Location{File: path, Class: file.SmaliClass.Name, Method: method.Name, Line: line}
					pending = paymentRegisterValue{}
					if flags := paymentGetterSecret(call, methods); flags != 0 {
						pending = paymentRegisterValue{flags: flags, evidence: []bankingWitness{{loc, "Payment secret model getter: " + call.FullSignature()}}}
					}
					if call.Method == "<init>" && len(call.Registers) > 1 {
						bound := paymentConstructorValues(call, values, methods)
						if bound.flags != 0 {
							bound.object = path + ":" + strconv.Itoa(line)
							bound.evidence = append(bound.evidence, bankingWitness{loc, "Secret getter values passed to request constructor: " + call.FullSignature()})
							values[call.Registers[0]] = bound
						}
					}
					if endpoint := methods[bankingInvokeTargetSignature(call)]; endpoint != nil {
						body := bankingRetrofitBodyRegister(endpoint.method)
						if body >= 0 && body < len(call.Registers) {
							value := values[call.Registers[body]]
							if value.flags&1 != 0 || value.flags&6 == 6 {
								evidence := slices.Clone(value.evidence)
								evidence = append(evidence, bankingWitness{loc, "Sensitive request object is the Retrofit @Body argument: " + call.FullSignature()}, bankingWitness{finding.Location{File: endpoint.path, Class: endpoint.class.Name, Method: endpoint.method.Name, Line: endpoint.method.LineStart}, "POST/PUT/PATCH endpoint declares @Body for this argument: " + endpoint.method.FullSignature(endpoint.class.Name)})
								desc := "App code reads explicit UPI PIN or card-number/CVV fields from a payment model, passes those getter values to a request constructor and binds that request object to the same Retrofit write call's @Body parameter. This exposes payment authentication secrets to the configured endpoint if executed."
								item := finding.FromLegacy(finding.LegacyInput{RuleID: nativePaymentSecretSubmissionRule, Detector: "android_native_payment", Kind: finding.KindVulnerability, Category: string(types.CategoryBankingThreat), Title: "Payment authentication secrets in a remote request body", Description: desc, Severity: "high", Confidence: .94, EvidenceType: "static_request_body", Evidence: evidence[0].value, Location: evidence[0].location})
								for _, w := range evidence[1:] {
									item.Evidence = append(item.Evidence, finding.NewEvidence("static_request_body", "Bound payment request value", w.value, w.location))
									if !slices.Contains(item.Locations, w.location) {
										item.Locations = append(item.Locations, w.location)
									}
								}
								item.Explanation = &finding.Explanation{Status: "static_data_flow", Summary: desc, Limitations: []string{"The bounded straight-line recognizer binds model getter values, a request constructor and the Retrofit body argument. Screen input provenance, configured destination ownership, authorization, execution and successful delivery remain unverified."}, NextChecks: []string{"Inspect the model's UI submit handlers, resolve the Retrofit base URL and confirm the request body at runtime."}}
								out = append(out, item)
							}
						}
					}
					if call.Method != "<init>" {
						for _, reg := range call.Registers {
							if object := values[reg].object; object != "" {
								for alias, value := range values {
									if value.object == object {
										delete(values, alias)
									}
								}
							}
						}
					}
					continue
				}
				if len(parts) >= 2 && strings.HasPrefix(parts[0], "move-result") {
					values[boundListenerRegister(method, parts[1])] = pending
					pending = paymentRegisterValue{}
					continue
				}
				if len(parts) >= 3 && strings.HasPrefix(parts[0], "move-object") {
					values[boundListenerRegister(method, parts[1])] = values[boundListenerRegister(method, parts[2])]
					continue
				}
				if parts[0] == "check-cast" {
					continue
				}
				if field, ok := writes[line]; ok {
					if object := values[boundListenerRegister(method, field.Object)].object; object != "" {
						for alias, value := range values {
							if value.object == object {
								delete(values, alias)
							}
						}
					}
				}
				if dest := parseDestRegister(code); dest != "" {
					delete(values, boundListenerRegister(method, dest))
				}
			}
		}
	}
	return out
}
