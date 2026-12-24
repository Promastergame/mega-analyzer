package pipeline

import (
	"regexp"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

var (
	paymentHTMLComments = regexp.MustCompile(`(?s)<!--.*?-->`)
	paymentInputTags    = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	paymentFieldAttrs   = regexp.MustCompile(`(?i)\s(name|id|autocomplete)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	paymentScripts      = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script\s*>`)
	paymentEventAttrs   = regexp.MustCompile(`(?i)\son[a-z]+\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	paymentNativeCall   = regexp.MustCompile(`\b(?:window\.)?(?:Android|android|Native|native|WebAppInterface|webAppInterface|[A-Za-z_$][\w$]*Bridge)\s*\.\s*[A-Za-z_$][\w$]*\s*\(`)
)

// This identifies the form and JS bridge as a reviewable source artifact. The
// cross-file behavior pass supplies independent collection context; a payment
// form by itself is not identified as a phishing app.
func detectPaymentHTMLBridge(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	if analysis.IsLibrary || len(ctx.Content) > 2<<20 {
		return
	}
	content := paymentHTMLComments.ReplaceAllString(string(ctx.Content), "")
	var code []string
	for _, script := range paymentScripts.FindAllStringSubmatch(content, -1) {
		code = append(code, script[1])
	}
	for _, event := range paymentEventAttrs.FindAllStringSubmatch(content, -1) {
		code = append(code, firstNonEmpty(event[1], event[2]))
	}
	call := paymentNativeCall.FindString(paymentExecutableJS(strings.Join(code, "\n")))
	if call == "" {
		return
	}
	card, cvv, pin, account := false, false, false, false
	for _, tag := range paymentInputTags.FindAllString(content, -1) {
		for _, attr := range paymentFieldAttrs.FindAllStringSubmatch(tag, -1) {
			field := strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(firstNonEmpty(attr[2], attr[3], attr[4])))
			card = card || strings.Contains(field, "cardnumber") || strings.Contains(field, "ccnumber") || strings.Contains(field, "cardno")
			cvv = cvv || field == "cvv" || field == "cvc" || field == "cccsc"
			pin = pin || strings.Contains(field, "upipin") || strings.Contains(field, "atmpin") || strings.Contains(field, "mpin")
			account = account || strings.Contains(field, "accountnumber") || strings.Contains(field, "upiid") || strings.Contains(field, "mobile")
		}
	}
	if !(card && cvv || pin && account) {
		return
	}
	pattern := "Payment credential input fields with native bridge call: " + call
	form := finding.NewEvidence("html_form_and_bridge", "Payment-sensitive input attributes and native JavaScript call expression", pattern, finding.Location{File: analysis.Path, Line: 1})
	analysis.AndroidPaymentForm = &form
	m := newMatch(types.CategoryBankingThreat, analysis.Path, 1,
		"HTML input attributes request card/CVV or payment PIN/account values and JavaScript calls a native bridge. Credential-to-bridge data flow and phishing intent require review.", pattern, false)
	m.Severity, m.Score, m.EvidenceType = types.SeverityInfo, 0, "html_form_and_bridge"
	m.Metadata = map[string]string{"rule_id": "android.asset.payment_form_native_bridge", "finding_kind": "inventory", "title": "Payment credential form with native JavaScript bridge"}
	m.Explanation = &finding.Explanation{Status: "observation", Summary: m.Context,
		Conditions:  []string{"Payment-sensitive input attributes", "Native bridge call expression: " + call},
		Limitations: []string{"A legitimate payment UI can have the same form. Static text does not prove the asset is loaded, the input reaches the call, or the bridge exists at runtime."},
		NextChecks:  []string{"Inspect the submit handler, WebView asset loader, addJavascriptInterface registration and the bridge's native call graph."}}
	analysis.Matches = append(analysis.Matches, m)
}

// Ignore text examples in JS comments and string literals. This is a bounded
// lexical scan, not a JavaScript parser or a proof of executable control flow.
func paymentExecutableJS(code string) string {
	buf := []byte(code)
	quote := byte(0)
	lineComment, blockComment := false, false
	for i := 0; i < len(buf); i++ {
		c := buf[i]
		if lineComment {
			if c == '\n' || c == '\r' {
				lineComment = false
			} else {
				buf[i] = ' '
			}
			continue
		}
		if blockComment {
			buf[i] = ' '
			if c == '*' && i+1 < len(buf) && buf[i+1] == '/' {
				buf[i+1] = ' '
				i++
				blockComment = false
			}
			continue
		}
		if quote != 0 {
			buf[i] = ' '
			if c == '\\' && i+1 < len(buf) {
				buf[i+1] = ' '
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote, buf[i] = c, ' '
		} else if c == '/' && i+1 < len(buf) && (buf[i+1] == '/' || buf[i+1] == '*') {
			lineComment, blockComment = buf[i+1] == '/', buf[i+1] == '*'
			buf[i], buf[i+1] = ' ', ' '
			i++
		}
	}
	return string(buf)
}
