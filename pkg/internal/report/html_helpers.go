package report

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"html"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"mega-analyzer/pkg/internal/types"
)

// ═══════════════════════════════════════════════════════════════════════════════
// HELPER FUNCTIONS
// ═══════════════════════════════════════════════════════════════════════════════

func renderCodeLinesEnhanced(sb htmlWriter, lines []CodeLine, isMatchLine bool) {
	for _, line := range lines {
		rowClass := "code-row"
		if isMatchLine || line.IsMatch {
			rowClass += " code-row-match"
		}
		sb.WriteString(fmt.Sprintf(`<div class="%s">`, rowClass))
		sb.WriteString(fmt.Sprintf(`<span class="line-no">%d</span>`, line.Number))
		sb.WriteString(`<span class="code-line-content">`)
		sb.WriteString(html.EscapeString(line.Content))
		sb.WriteString(`</span></div>`)
	}
}

func firstLineNum(before []CodeLine, matchLine int) int {
	if len(before) > 0 {
		return before[0].Number
	}
	return matchLine
}

func lastLineNum(after []CodeLine, matchLine int) int {
	if len(after) > 0 {
		return after[len(after)-1].Number
	}
	return matchLine
}

// truncate shortens s to at most maxLen bytes, appending "..." when cut.
// The cut respects UTF-8 rune boundaries so multi-byte characters are never
// split in half (the old byte slice produced mojibake in the HTML output).
func truncate(s string, maxLen int) string {
	if maxLen <= 3 || len(s) <= maxLen {
		return s
	}
	cut := maxLen - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// ═══════════════════════════════════════════════════════════════════════════════
// ICON HELPERS
// ═══════════════════════════════════════════════════════════════════════════════

var (
	iconPaths     map[string]string
	iconPathsOnce sync.Once
)

// initIcons is safe for concurrent reporters: the previous bare nil-check
// raced when two goroutines generated reports at the same time.
func initIcons() {
	iconPathsOnce.Do(parseIconSprite)
}

func parseIconSprite() {
	iconPaths = make(map[string]string)

	// Simple robust parsing of iconSprite constant
	data := iconSprite
	for {
		startTag := "<symbol id=\"icon-"
		idx := strings.Index(data, startTag)
		if idx == -1 {
			break
		}
		data = data[idx+len(startTag):]
		endId := strings.Index(data, "\"")
		if endId == -1 {
			break
		}
		id := data[:endId]

		data = data[endId:]
		startContent := strings.Index(data, ">")
		if startContent == -1 {
			break
		}
		data = data[startContent+1:]

		endSymbol := strings.Index(data, "</symbol>")
		if endSymbol == -1 {
			break
		}
		content := data[:endSymbol]
		iconPaths[id] = content
		data = data[endSymbol+len("</symbol>"):]
	}
}

func icon(id string) string {
	return iconWithClass(id, "")
}

func iconWithClass(id, class string) string {
	initIcons()
	cls := "icon icon-" + id
	if class != "" {
		cls += " " + class
	}
	content := iconPaths[id]
	if content == "" {
		// Fallback to use href if icon is not found in sprite
		return fmt.Sprintf(
			`<svg class="%s" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><use href="#icon-%s"></use></svg>`,
			cls, id)
	}
	return fmt.Sprintf(
		`<svg class="%s" viewBox="0 0 24 24" aria-hidden="true" focusable="false">%s</svg>`,
		cls, content)
}

func iconForRisk(r types.RiskLevel) string {
	switch r {
	case types.RiskCritical, types.RiskHigh:
		return icon("alert-triangle")
	case types.RiskMedium:
		return icon("alert-circle")
	case types.RiskLow, types.RiskNone:
		return icon("circle")
	default:
		return icon("circle")
	}
}

func iconForRiskClass(risk string) string {
	switch strings.ToLower(risk) {
	case "critical", "high":
		return icon("alert-triangle")
	case "medium":
		return icon("alert-circle")
	case "low", "none", "clean":
		return icon("circle")
	case "info":
		return icon("info-circle")
	default:
		return icon("circle")
	}
}

func iconForPriority(priority int) string {
	switch types.Priority(priority) {
	case types.PriorityCritical, types.PriorityHigh:
		return icon("alert-triangle")
	case types.PriorityMedium:
		return icon("alert-circle")
	case types.PriorityLow:
		return icon("circle")
	default:
		return icon("info-circle")
	}
}

func iconForGroup(group string) string {
	switch group {
	case types.GroupLicense:
		return icon("key")
	case types.GroupBilling:
		return icon("credit-card")
	case types.GroupPremium:
		return icon("star")
	case types.GroupSubscription:
		return icon("repeat")
	case types.GroupTrial:
		return icon("clock")
	case types.GroupSecurity:
		return icon("shield")
	case types.GroupThreatRules:
		return icon("alert-hex")
	case types.GroupPiracy:
		return icon("skull")
	case types.GroupAds:
		return icon("speakerphone")
	case types.GroupAnalytics:
		return icon("chart-bar")
	case types.GroupConfig:
		return icon("cloud")
	case types.GroupObfuscation:
		return icon("code")
	case types.GroupNetwork:
		return icon("world")
	case types.GroupTechnical:
		return icon("tool")
	case types.GroupDevice:
		return icon("device-mobile")
	case types.GroupCodeLoading:
		return icon("code")
	case types.GroupManifest:
		return icon("file-code")
	case types.GroupResources:
		return icon("folder")
	default:
		return icon("help-circle")
	}
}

var categoryGroupByName = func() map[string]string {
	m := make(map[string]string, 128)
	for _, cat := range types.GetAllCategories() {
		info := types.GetCategoryInfo(cat)
		if info.Name != "" {
			m[info.Name] = info.Group
		}
	}
	return m
}()

func iconForCategoryName(name string) string {
	if group, ok := categoryGroupByName[name]; ok {
		return iconForGroup(group)
	}
	return icon("tag")
}

func iconForContext(ctx string) string {
	switch ctx {
	case "code":
		return icon("code")
	case "resource":
		return icon("folder")
	case "manifest":
		return icon("file-text")
	case "asset":
		return icon("package")
	default:
		return icon("help-circle")
	}
}

func ifStr(cond bool, t, f string) string {
	if cond {
		return t
	}
	return f
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func boolToJS(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func uniqueMatchCategories(matches []HTMLMatchView) []string {
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
	for _, m := range matches {
		seen[m.Category] = struct{}{}
	}
	categories := make([]string, 0, len(seen))
	for cat := range seen {
		categories = append(categories, cat)
	}
	sort.Strings(categories)
	return categories
}

func buildSnippetPreview(match HTMLMatchView, maxLines int) string {
	if maxLines <= 1 {
		content := strings.TrimSpace(match.SnippetMatch.Content)
		if content == "" {
			return "(empty line)"
		}
		return truncate(content, 80)
	}

	before := match.SnippetBefore
	after := match.SnippetAfter
	wantBefore := (maxLines - 1) / 2
	wantAfter := maxLines - 1 - wantBefore

	if len(before) > wantBefore {
		before = before[len(before)-wantBefore:]
	}
	if len(after) > wantAfter {
		after = after[:wantAfter]
	}

	lines := make([]string, 0, len(before)+1+len(after))
	for _, line := range before {
		lines = append(lines, strings.TrimSpace(line.Content))
	}
	lines = append(lines, "» "+strings.TrimSpace(match.SnippetMatch.Content))
	for _, line := range after {
		lines = append(lines, strings.TrimSpace(line.Content))
	}

	preview := strings.Join(lines, " | ")
	if preview == "" {
		return "(empty)"
	}
	return truncate(preview, 120)
}

// generateMatchID creates unique ID for each match
func generateMatchID(file string, line int, category string) string {
	data := fmt.Sprintf("%s:%d:%s", file, line, category)
	hash := md5.Sum([]byte(data))
	return hex.EncodeToString(hash[:8])
}

// ═══════════════════════════════════════════════════════════════════════════════
// NEW HELPERS: Context (#1), Explanations (#7), Scoring (#8)
// ═══════════════════════════════════════════════════════════════════════════════

// inferFileContext determines context type from file path (#1)
func inferFileContext(filePath string) string {
	lower := strings.ToLower(filePath)

	switch {
	case strings.Contains(lower, "androidmanifest"):
		return "manifest"
	case strings.HasSuffix(lower, ".xml"):
		return "resource"
	case strings.HasSuffix(lower, ".smali") || strings.HasSuffix(lower, ".java") ||
		strings.HasSuffix(lower, ".kt") || strings.HasSuffix(lower, ".dex"):
		return "code"
	case strings.Contains(lower, "assets/") || strings.HasSuffix(lower, ".js") ||
		strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".html"):
		return "asset"
	default:
		return "unknown"
	}
}

// contextDisplay returns icon, label, and CSS class for a context type (#1)
func (r *HTMLReporter) contextDisplay(ctx string) (icon, label, class string) {
	switch ctx {
	case "code":
		return iconForContext("code"), r.ui("Code"), "ctx-code"
	case "resource":
		return iconForContext("resource"), r.ui("Resource"), "ctx-resource"
	case "manifest":
		return iconForContext("manifest"), r.ui("Manifest"), "ctx-manifest"
	case "asset":
		return iconForContext("asset"), r.ui("Asset file"), "ctx-asset"
	default:
		return iconForContext("unknown"), r.ui("Unknown"), "ctx-unknown"
	}
}

// buildContextBadge generates HTML for inline context badge (#1)
func (r *HTMLReporter) buildContextBadge(item DetectionItem) string {
	ctx := inferFileContext(item.File)
	icon, label, class := r.contextDisplay(ctx)
	return fmt.Sprintf(`<span class="ctx-badge %s">%s %s</span>`, class, icon, label)
}

// getPatternExplanation returns human-readable explanation for a pattern (#7)
func (r *HTMLReporter) getPatternExplanation(category, pattern string) string {
	lowerCat := strings.ToLower(category)
	lowerPat := strings.ToLower(pattern)

	// Known pattern explanations
	explanations := map[string]string{
		// Piracy sites
		"androeed":     r.ui("Reference to androeed.ru, a site for modified APK."),
		"happymod":     r.ui("Modified app catalog reference HappyMod."),
		"apkpure":      r.ui("Third-party store reference APKPure."),
		"apkmirror":    r.ui("App catalog reference APKMirror."),
		"mobilism":     r.ui("Forum reference Mobilism."),
		"4pda":         r.ui("Forum reference 4PDA."),
		"an1":          r.ui("Reference to AN1.com, a catalog of modified APK."),
		"apkmody":      r.ui("Reference to a catalog of modified APKMody."),
		"rexdl":        r.ui("Website reference RexDL."),
		"revdl":        r.ui("Website reference RevDL."),
		"luckypatcher": r.ui("Reference to Lucky Patcher, an app modification tool."),
		// Behavior indicators
		"premium":   r.ui("Paid feature reference."),
		"crack":     r.ui("String related to app modification or licensing."),
		"patch":     r.ui("Code modification reference."),
		"keygen":    r.ui("Key generation reference."),
		"license":   r.ui("License-related code."),
		"hack":      r.ui("Modification-related keyword. Inspect its context."),
		"mod":       r.ui("Possible reference to a modified app."),
		"pirate":    r.ui("Unofficial distribution reference."),
		"watermark": r.ui("Watermark reference."),
		"signature": r.ui("Signature-related code."),
		"debug":     r.ui("Debug code or configuration."),
		"root":      r.ui("Root access reference."),
		"emulator":  r.ui("Emulator check indicator."),
		"hook":      r.ui("Call interception reference."),
		"obfuscat":  r.ui("Code obfuscation indicator."),
		"decrypt":   r.ui("Decryption reference."),
		"inject":    r.ui("Code injection reference."),
		"tamper":    r.ui("Application integrity check."),
		"unlock":    r.ui("Feature unlock reference."),
		"subscri":   r.ui("Subscription-related code."),
		"purchas":   r.ui("Purchase-related code."),
		"billing":   r.ui("Billing-related code."),
		"validate":  r.ui("Input or condition validation."),
		"verif":     r.ui("Authenticity or integrity check."),
	}

	// Try to match against known patterns
	for key, explanation := range explanations {
		if strings.Contains(lowerPat, key) || strings.Contains(lowerCat, key) {
			return explanation
		}
	}

	// Category-based fallback
	categoryFallbacks := map[string]string{
		"piracy":  r.ui("Reference to distribution of modified APK."),
		"crack":   r.ui("String related to app modification or licensing."),
		"license": r.ui("License-related code."),
		"billing": r.ui("Billing-related code."),
		"secur":   r.ui("Security or integrity check."),
	}

	for key, explanation := range categoryFallbacks {
		if strings.Contains(lowerCat, key) {
			return explanation
		}
	}

	return r.ui("No additional details")
}

// ruleSeverityClass maps severity string to CSS class for rule-card
func ruleSeverityClass(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "sev-critical"
	case "high":
		return "sev-high"
	case "medium":
		return "sev-medium"
	case "low":
		return "sev-low"
	case "info":
		return "sev-info"
	default:
		return "sev-info"
	}
}
