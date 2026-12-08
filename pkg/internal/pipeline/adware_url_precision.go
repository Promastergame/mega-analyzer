package pipeline

import (
	"fmt"
	"strings"

	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

const advertisingLoadFact = "adware.webview_ad_url"

// A domain in a blocklist or contains() comparison does not establish an ad
// request. Require a resolved HTTP(S) URL as the actual WebView loadUrl argument
// on one straight-line method path; register writes and branches discard it.
func advertisingWebViewWitness(method *types.SmaliMethod, path, class string) (rules.EvidenceSource, bool) {
	if method == nil || !behaviorMethodCalls(method, "loadUrl") {
		return rules.EvidenceSource{}, false
	}
	values := newControlLiterals()
	for offset, raw := range method.Body {
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if strings.HasPrefix(line, "invoke-") {
			call, ok := parseCryptoInvoke(line)
			if !ok || (!strings.HasPrefix(line, "invoke-virtual") && !strings.HasPrefix(line, "invoke-super")) ||
				serviceClassDescriptor(call.classDesc) != "android/webkit/WebView" || call.method != "loadUrl" || len(call.registers) < 2 {
				continue
			}
			if !strings.HasSuffix(call.raw, "->loadUrl(Ljava/lang/String;)V") && !strings.HasSuffix(call.raw, "->loadUrl(Ljava/lang/String;Ljava/util/Map;)V") {
				continue
			}
			value := values.strings[call.registers[1]]
			if advertisingURL(value) {
				return rules.EvidenceSource{File: path, Line: method.LineStart + offset, Class: class, Method: method.Name,
					Snippet: fmt.Sprintf("%d: %s\nResolved URL: %s", method.LineStart+offset, line, value)}, true
			}
			continue
		}
		values.step(line)
	}
	return rules.EvidenceSource{}, false
}

func qualifyAdvertisingRules(results []rules.RuleEvaluationResult, ctx *rules.ConditionContext) {
	proof, proven := ctx.Sources["fact"][advertisingLoadFact]
	if !proven {
		return
	}
	for i := range results {
		if results[i].RuleID != "adware_aggressive" {
			continue
		}
		results[i].Severity, results[i].Score, results[i].FindingKind = "medium", 55, "malware"
		results[i].RuleName = "WebView loads an advertising URL"
		results[i].Message = "A resolved advertising URL reaches WebView.loadUrl on one straight-line method path in code that also matches the advertising capability profile. Static loading code does not establish runtime display, aggressive advertising or click fraud."
		results[i].Evidence = append([]rules.ConditionEvidence{{Type: "fact", Expected: advertisingLoadFact, Observed: advertisingLoadFact, Source: proof}}, results[i].Evidence...)
	}
}
