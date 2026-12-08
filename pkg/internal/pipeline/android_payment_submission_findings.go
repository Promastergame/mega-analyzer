package pipeline

import (
	"net"
	"net/url"
	"regexp"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const paymentPINSubmissionRule = "android.asset.payment_pin_remote_submission"

var paymentInlineScripts = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
var paymentScriptAttrs = regexp.MustCompile(`(?i)\b(src|type)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)

type paymentJSToken struct {
	text, literal string
	start, end    int
	scope         int
	quoted        bool
}

// This deliberately recognizes a small, reviewable JS subset, not arbitrary
// JavaScript data flow: an unambiguous PIN property in an inline object (or a
// local object declaration), serialized as the body of that same fetch call.
// Every script and every object binding is isolated; no APK/stage can donate
// its sensitive source to a request in another source artifact.
func detectPaymentPINSubmission(ctx *FileDetectContext, file *types.FileAnalysis) {
	if file.IsLibrary || len(ctx.Content) > 2<<20 {
		return
	}
	content := string(ctx.Content)
	content = paymentHTMLComments.ReplaceAllStringFunc(content, func(s string) string {
		return strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' {
				return r
			}
			return ' '
		}, s)
	})
	for _, script := range paymentInlineScripts.FindAllStringSubmatchIndex(content, -1) {
		attrs := content[script[2]:script[3]]
		executable := true
		for _, attr := range paymentScriptAttrs.FindAllStringSubmatch(attrs, -1) {
			value := strings.ToLower(strings.TrimSpace(firstNonEmpty(attr[2], attr[3], attr[4])))
			if strings.EqualFold(attr[1], "src") || value != "" && value != "text/javascript" && value != "application/javascript" && value != "module" {
				executable = false
			}
		}
		if !executable {
			continue
		}
		code := content[script[4]:script[5]]
		tokens, ok := paymentJSTokens(code)
		if !ok {
			continue
		}
		for i := 0; i+1 < len(tokens); i++ {
			if tokens[i].quoted || tokens[i].text != "fetch" || tokens[i+1].text != "(" {
				continue
			}
			start := i
			if i > 0 && tokens[i-1].text == "." {
				if i < 2 || tokens[i-2].text != "window" || i > 2 && tokens[i-3].text == "." {
					continue
				}
				start = i - 2
			} else if i > 0 && (tokens[i-1].text == "function" || tokens[i-1].text == "new") {
				continue
			}
			end := paymentJSClose(tokens, i+1)
			if end < 0 {
				continue
			}
			args, ok := paymentJSSplit(tokens, i+2, end)
			if !ok || len(args) != 2 {
				continue
			}
			destination, ok := paymentRemoteURL(tokens[args[0][0]:args[0][1]])
			if !ok {
				continue
			}
			options, ok := paymentJSObject(tokens, args[1][0], args[1][1])
			if !ok {
				continue
			}
			method, hasMethod := options["method"]
			body, hasBody := options["body"]
			if !hasMethod || !hasBody || method[1]-method[0] != 1 || !tokens[method[0]].quoted {
				continue
			}
			verb := strings.ToUpper(tokens[method[0]].literal)
			if verb != "POST" && verb != "PUT" && verb != "PATCH" {
				continue
			}
			b := tokens[body[0]:body[1]]
			if len(b) < 6 || b[0].text != "JSON" || b[1].text != "." || b[2].text != "stringify" || b[3].text != "(" || paymentJSClose(b, 3) != len(b)-1 {
				continue
			}
			payloadStart, payloadEnd := body[0]+4, body[1]-1
			if payloadEnd-payloadStart == 1 {
				payloadStart, payloadEnd, ok = paymentLocalObject(tokens, payloadStart, i)
				if !ok {
					continue
				}
			}
			payload, ok := paymentJSObject(tokens, payloadStart, payloadEnd)
			if !ok {
				continue
			}
			for key, value := range payload {
				// Generic "pin" is intentionally insufficient, even alongside UPI
				// branding or an unrelated network/telemetry call.
				if strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(key)) != "upipin" {
					continue
				}
				if !paymentPINValue(tokens[value[0]:value[1]], tokens) {
					continue
				}
				location := func(token int) finding.Location {
					offset := script[4] + tokens[token].start
					line := strings.Count(content[:offset], "\n") + 1
					col := offset - strings.LastIndex(content[:offset], "\n")
					return finding.Location{File: file.Path, Line: line, Column: col}
				}
				snippet := func(a, z int) string { return code[tokens[a].start:tokens[z-1].end] }
				desc := "Bundled JavaScript places a dynamic UPI PIN value in a structured payload and passes JSON.stringify of that payload as the body of the same " + verb + " fetch request to " + destination + ". This exposes a payment authentication secret to the remote endpoint if the code executes."
				item := finding.FromLegacy(finding.LegacyInput{RuleID: paymentPINSubmissionRule, Detector: "android_payment_asset", Kind: finding.KindVulnerability,
					Category: string(types.CategoryBankingThreat), Title: "UPI PIN in a remote request body", Description: desc, Severity: "high", Confidence: .94,
					EvidenceType: "static_request_body", Evidence: snippet(start, end+1), Location: location(start), ArtifactSHA256: file.Hash})
				item.Evidence = append(item.Evidence,
					finding.NewEvidence("sensitive_payload_property", "UPI PIN property and dynamic value", key+": "+snippet(value[0], value[1]), location(value[0]-2)),
					finding.NewEvidence("serialized_request_body", "Serialized payload bound to this request body", snippet(body[0], body[1]), location(body[0])),
					finding.NewEvidence("remote_request_destination", "HTTPS destination of the same fetch call (dynamic tail unresolved)", snippet(args[0][0], args[0][1]), location(args[0][0])))
				for _, e := range item.Evidence[1:] {
					item.Locations = append(item.Locations, e.Location)
				}
				item.Explanation = &finding.Explanation{Status: "static_data_flow", Summary: desc,
					Conditions:  []string{"Explicit upipin payload property with a dynamic input/collected-digit expression", "The same fetch call binds the HTTPS destination, write method and serialized sensitive request body"},
					Limitations: []string{"Static source evidence, not observed execution: asset loading, control-flow reachability, runtime values, network delivery, endpoint ownership and user consent are unverified. This finding alone does not establish phishing intent, theft or trojan attribution.", "The bounded JavaScript recognizer does not resolve arbitrary aliases, computed properties, template interpolation, external scripts or XMLHttpRequest."},
					NextChecks:  []string{"Verify the asset loader and input handler; inspect the request at runtime and establish authorization and destination ownership."}}
				file.AndroidPaymentSubmissions = append(file.AndroidPaymentSubmissions, item)
			}
		}
	}
}

// Retained typed source facts survive legacy match filtering and are projected
// without cross-file correlation, preserving each recovered artifact's scope.
func paymentPINSubmissionFindings(result *types.AnalysisResult) []finding.Finding {
	var out []finding.Finding
	for _, path := range sortedFilePaths(result) {
		if f := result.Files[path]; f != nil && !f.IsLibrary {
			out = append(out, f.AndroidPaymentSubmissions...)
		}
	}
	return out
}

func paymentRemoteURL(t []paymentJSToken) (string, bool) {
	if len(t) == 0 || !t[0].quoted {
		return "", false
	}
	u, err := url.Parse(t[0].literal)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.EqualFold(u.Hostname(), "localhost") {
		return "", false
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return "", false
	}
	// A dynamic tail may extend only an already fixed authority and path.
	if len(t) > 1 && u.Path == "" {
		return "", false
	}
	for i := 1; i < len(t); i += 2 {
		if i+1 >= len(t) || t[i].text != "+" || !(t[i+1].quoted || paymentJSIdentifier(t[i+1])) {
			return "", false
		}
	}
	if len(t) > 1 {
		return t[0].literal + "<dynamic>", true
	}
	return t[0].literal, true
}

func paymentPINValue(v, all []paymentJSToken) bool {
	if len(v) == 3 && paymentJSIdentifier(v[0]) && v[1].text == "." && v[2].text == "value" {
		return true
	}
	if len(v) == 8 && v[0].text == "document" && v[1].text == "." && (v[2].text == "getElementById" || v[2].text == "querySelector") && v[3].text == "(" && v[4].quoted && v[5].text == ")" && v[6].text == "." && v[7].text == "value" {
		return true
	}
	if len(v) != 6 || !paymentJSIdentifier(v[0]) || v[1].text != "." || v[2].text != "join" || v[3].text != "(" || !v[4].quoted || v[4].literal != "" || v[5].text != ")" {
		return false
	}
	// Require one initially empty collector, not a constant array or an
	// unrelated same-named variable in another function.
	declared := false
	for i := 1; i+3 < len(all); i++ {
		if all[i].quoted || all[i].text != v[0].text || (all[i-1].text != "let" && all[i-1].text != "const" && all[i-1].text != "var") {
			continue
		}
		if declared || all[i].start >= v[0].start || all[i+1].text != "=" || all[i+2].text != "[" || all[i+3].text != "]" {
			return false
		}
		declared = true
	}
	if !declared {
		return false
	}
	// A dynamic collector mutation must be a call, not a string/comment
	// example or a hardcoded digit list.
	for i := 0; i+3 < len(all); i++ {
		if !all[i].quoted && all[i].text == v[0].text && all[i+1].text == "." && all[i+2].text == "push" && all[i+3].text == "(" && i+4 < len(all) && paymentJSIdentifier(all[i+4]) {
			return true
		}
	}
	return false
}

func paymentLocalObject(t []paymentJSToken, reference, before int) (int, int, bool) {
	name, scope := t[reference].text, t[before].scope
	if !paymentJSIdentifier(t[reference]) {
		return 0, 0, false
	}
	for i := before - 1; i >= 1; i-- {
		if t[i].quoted || t[i].text != name || t[i].scope != scope {
			continue
		}
		if i+2 >= before || t[i+1].text != "=" || t[i+2].text != "{" || (t[i-1].text != "let" && t[i-1].text != "const" && t[i-1].text != "var") {
			return 0, 0, false
		}
		end := paymentJSClose(t, i+2)
		if end < 0 || end >= before {
			return 0, 0, false
		}
		// Reject intervening reads/writes/aliases, including property mutation.
		for j := end + 1; j < reference; j++ {
			if j >= before && j < reference && t[j].text == name {
				return 0, 0, false
			}
			if j < before && !t[j].quoted && t[j].text == name {
				return 0, 0, false
			}
		}
		return i + 2, end + 1, true
	}
	return 0, 0, false
}

func paymentJSObject(t []paymentJSToken, start, end int) (map[string][2]int, bool) {
	if start >= end || t[start].text != "{" || paymentJSClose(t, start) != end-1 {
		return nil, false
	}
	parts, ok := paymentJSSplit(t, start+1, end-1)
	if !ok {
		return nil, false
	}
	out := map[string][2]int{}
	for _, p := range parts {
		if p[1]-p[0] < 3 || t[p[0]+1].text != ":" || !(t[p[0]].quoted || paymentJSIdentifier(t[p[0]])) {
			return nil, false
		}
		key := t[p[0]].text
		if t[p[0]].quoted {
			key = t[p[0]].literal
		}
		if _, duplicate := out[key]; duplicate {
			return nil, false
		}
		out[key] = [2]int{p[0] + 2, p[1]}
	}
	return out, true
}

func paymentJSSplit(t []paymentJSToken, start, end int) ([][2]int, bool) {
	var out [][2]int
	part := start
	for i := start; i < end; i++ {
		if !t[i].quoted && strings.Contains("([{", t[i].text) {
			close := paymentJSClose(t, i)
			if close < 0 || close >= end {
				return nil, false
			}
			i = close
		} else if t[i].text == "," {
			if part == i {
				return nil, false
			}
			out = append(out, [2]int{part, i})
			part = i + 1
		}
	}
	if part < end {
		out = append(out, [2]int{part, end})
	}
	return out, true
}

func paymentJSClose(t []paymentJSToken, start int) int {
	if start >= len(t) || t[start].quoted {
		return -1
	}
	pairs := map[string]string{"(": ")", "[": "]", "{": "}"}
	want, ok := pairs[t[start].text]
	if !ok {
		return -1
	}
	stack := []string{want}
	for i := start + 1; i < len(t) && i-start <= 4096; i++ {
		if t[i].quoted {
			continue
		}
		if close, open := pairs[t[i].text]; open {
			stack = append(stack, close)
		} else if strings.Contains(")]}", t[i].text) {
			if len(stack) == 0 || stack[len(stack)-1] != t[i].text {
				return -1
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i
			}
		}
	}
	return -1
}

func paymentJSIdentifier(t paymentJSToken) bool {
	if t.quoted || t.text == "" {
		return false
	}
	c := t.text[0]
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// Tokenize instead of searching over comments and quoted examples. Unsupported
// slash expressions fail closed (including regex literals); backtick contents
// are opaque, so interpolation is intentionally outside this recognizer.
func paymentJSTokens(s string) ([]paymentJSToken, bool) {
	var out []paymentJSToken
	stack := []int{0}
	for i := 0; i < len(s); {
		if s[i] <= ' ' {
			i++
			continue
		}
		if len(out) >= 50000 {
			return nil, false
		}
		start := i
		if strings.HasPrefix(s[i:], "<!--") {
			for i < len(s) && s[i] != '\n' && s[i] != '\r' {
				i++
			}
			continue
		}
		if s[i] == '/' {
			if i+1 >= len(s) {
				return nil, false
			}
			if s[i+1] == '/' {
				for i < len(s) && s[i] != '\n' && s[i] != '\r' {
					i++
				}
				continue
			}
			if s[i+1] != '*' {
				return nil, false
			}
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return nil, false
			}
			i += end + 4
			continue
		}
		t := paymentJSToken{start: start, scope: stack[len(stack)-1]}
		if s[i] == '\'' || s[i] == '"' || s[i] == '`' {
			q := s[i]
			i++
			var literal strings.Builder
			closed := false
			for i < len(s) {
				if s[i] == q {
					i++
					closed = true
					break
				}
				if s[i] == '\\' {
					// Preserve escaped text as an opaque literal. It cannot become
					// executable syntax or an accepted sensitive key/HTTPS prefix.
					if i+1 >= len(s) {
						return nil, false
					}
					literal.WriteByte('\\')
					i++
				}
				literal.WriteByte(s[i])
				i++
			}
			if !closed {
				return nil, false
			}
			t.quoted, t.literal, t.text = true, literal.String(), s[start:i]
		} else if c := s[i]; c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			i++
			for i < len(s) {
				c = s[i]
				if !(c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
					break
				}
				i++
			}
			t.text = s[start:i]
		} else {
			t.text = s[i : i+1]
			i++
		}
		t.end = i
		out = append(out, t)
		if !t.quoted && t.text == "{" {
			stack = append(stack, start+1)
		}
		if !t.quoted && t.text == "}" {
			if len(stack) <= 1 {
				return nil, false
			}
			stack = stack[:len(stack)-1]
		}
	}
	return out, len(stack) == 1
}
