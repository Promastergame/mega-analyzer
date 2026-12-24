package pipeline

import (
	"fmt"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

var upiPaymentActivityNames = []string{
	"CardPaymentActivity",
	"UpIPinActivity",
	"VerifyingUpiPinActivity",
	"WrongUpiPinActivity",
	"CardFailedActivity",
}

// bankUPICardPhishingFindings correlates payment/PIN UI names with concrete
// SMS or notification interception APIs inside one app/code container.
func bankUPICardPhishingFindings(result *types.AnalysisResult) []finding.Finding {
	if result == nil {
		return nil
	}
	type stage struct {
		activities         []string
		intercepts         []string
		activityLocations  map[string]finding.Location
		interceptLocations map[string]finding.Location
		paths              []string
	}
	stages := map[string]*stage{}
	owners := recoveredManifestOwners(result)
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || !file.IsAppCode || file.IsLibrary || file.SmaliClass == nil || file.SmaliClass.IsLibrary {
			continue
		}
		scope := manifestReachabilityScope(canonicalArtifactPath(result.TargetDir, path), file, owners)
		if scope != "outer" && file.Hash != "" {
			scope = file.Hash
		} else if scope != "outer" {
			if prefix, _, ok := strings.Cut(path, "#code/"); ok {
				scope = prefix
			} else {
				scope = path
			}
		}
		current := stages[scope]
		if current == nil {
			current = &stage{
				activityLocations:  make(map[string]finding.Location),
				interceptLocations: make(map[string]finding.Location),
			}
			stages[scope] = current
		}
		className := file.SmaliClass.Name
		// R8 emits dozens of synthetic companions (for example
		// CardPaymentActivity$$ExternalSyntheticLambda0 and
		// CardPaymentActivity$onCreate$12).  They are implementation details of
		// the same screen, not additional phishing screens.  Keep only the base
		// Activity name in the report.
		activity := canonicalUPIActivityName(className)
		if activity != "" {
			current.activities = append(current.activities, activity)
			previous, exists := current.activityLocations[activity]
			if !exists || (strings.Contains(previous.Class, "$") && !strings.Contains(className, "$")) {
				current.activityLocations[activity] = finding.Location{File: path, Class: className}
			}
		}
		var apis []string
		for _, method := range file.SmaliClass.Methods {
			node := &bankingMethodNode{path: path, class: file.SmaliClass, method: &method}
			for _, invoke := range method.Invokes {
				sig := invoke.FullSignature()
				if strings.Contains(sig, "SmsMessage;->getDisplayMessageBody(") ||
					strings.Contains(sig, "StatusBarNotification;->getNotification(") ||
					strings.Contains(sig, "NotificationListenerService;->onNotificationPosted(") || bankingSMSProviderRead(node, invoke) {
					apis = append(apis, sig)
					if _, exists := current.interceptLocations[sig]; !exists {
						line := invoke.Line
						if line == 0 {
							line = method.LineStart
						}
						current.interceptLocations[sig] = finding.Location{File: path, Class: className, Method: method.Name, Line: line}
					}
				}
			}
		}
		if strings.HasSuffix(strings.TrimSuffix(className, ";"), "MyNotificationListener") {
			component := "NotificationListenerService component: " + className
			apis = append(apis, component)
			current.interceptLocations[component] = finding.Location{File: path, Class: className}
		}
		if len(apis) > 0 {
			current.intercepts = append(current.intercepts, apis...)
		}
		if activity != "" || len(apis) > 0 {
			current.paths = append(current.paths, path)
		}
	}

	var out []finding.Finding
	scopes := make([]string, 0, len(stages))
	for scope := range stages {
		scopes = append(scopes, scope)
	}
	sort.Strings(scopes)
	for _, scope := range scopes {
		stage := stages[scope]
		if len(stage.activities) == 0 || len(stage.intercepts) == 0 {
			continue
		}
		sort.Strings(stage.activities)
		sort.Strings(stage.intercepts)
		sort.Strings(stage.paths)
		activities := uniqueStrings(stage.activities)
		intercepts := uniqueStrings(stage.intercepts)
		location := stage.paths[0]
		for _, path := range stage.paths {
			if strings.Contains(path, "MyNotificationListener") || strings.Contains(path, "SmsReceiver") {
				location = path
				break
			}
		}
		description := fmt.Sprintf("App code in one container contains payment/PIN screens (%s) together with SMS/MMS or notification collection (%s). This combination is consistent with a banking-phishing workflow; class names and API references alone do not prove credential capture or exfiltration.", strings.Join(activities, ", "), strings.Join(intercepts, ", "))
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: "bank_upi_card_phishing_ui", Detector: "recovered_stage_banking_profile", Kind: finding.KindMalware,
			Category: string(types.CategoryBankingThreat), Title: "UPI/card phishing screens with message interception",
			Description: description, Severity: "medium", Confidence: 0.82,
			EvidenceType: "recovered_banking_ui", Evidence: description,
			Location: finding.Location{File: location},
		})
		for _, activity := range activities {
			item.Evidence = append(item.Evidence, finding.NewEvidence("activity_class", "Recovered payment/PIN screen class", activity, stage.activityLocations[activity]))
		}
		for _, api := range intercepts {
			item.Evidence = append(item.Evidence, finding.NewEvidence("message_interception_api", "Recovered SMS/notification interception reference", api, stage.interceptLocations[api]))
		}
		item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
			Limitations: []string{"The rule correlates class and API references within one recovered code stage. It does not establish that the screens collect credentials, that the APIs reach these screens, or that captured data is transmitted."},
			NextChecks:  []string{"Inspect the payment form submit handlers and follow PIN/card values into local storage, SMS or network sinks."}}
		out = append(out, item)
	}
	return out
}

func canonicalUPIActivityName(className string) string {
	name := strings.TrimSpace(className)
	if strings.HasPrefix(name, "L") && strings.HasSuffix(name, ";") {
		name = name[1 : len(name)-1]
	}
	name = strings.ReplaceAll(name, ".", "/")
	if slash := strings.LastIndexByte(name, '/'); slash >= 0 {
		name = name[slash+1:]
	}
	if dollar := strings.IndexByte(name, '$'); dollar >= 0 {
		name = name[:dollar]
	}
	for _, activity := range upiPaymentActivityNames {
		if name == activity {
			return activity
		}
	}
	return ""
}

func uniqueStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}
