// pkg/internal/pipeline/hidden_array_strings_detector.go
//
// # H I D D E N   S T R I N G   A R R A Y   D E T E C T O R
//
// Recovers strings that malware hides inside fill-array-data payloads instead
// of const-string literals. A real-world DexGuard-style sample stored its C2
// URL as a UTF-16 char array (".array-data 2" with one 16-bit word per line):
// plaintext URL regexes, the dex string-pool scan and the endpoint detector
// all miss it, because the bytes never appear as a contiguous "https://..."
// run anywhere in the APK.
//
// The detector decodes ".array-data" blocks (width 1 → raw bytes, width 2 →
// UTF-16 code units, width 4 → UTF-32 code points), strips invisible unicode
// separators (variation selectors, combining marks — the same trick the
// sample's app label uses), and feeds the recovered text through the same
// endpoint classifier and risk scoring as plaintext URLs.
//
// A second pass recovers plaintext email addresses from smali lines: the
// endpoint detector owns URLs, but no other detector extracted emails.
package pipeline

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

// ── Limits (per file) ────────────────────────────────────────────────────────

const (
	hiddenArrayMaxBlocks     = 128  // array blocks decoded per file
	hiddenArrayMaxWords      = 8192 // words kept per block (32 KiB of UTF-16)
	hiddenArrayMaxMatches    = 12   // findings emitted per file
	hiddenArrayMinTokenRunes = 6    // shortest URL/email substring worth reporting
)

// ── Detector ─────────────────────────────────────────────────────────────────

type HiddenArrayStringsDetector struct {
	endpoints *EndpointDetector // shared classifier, skip lists and risk scoring

	urlRe   *regexp.Regexp
	emailRe *regexp.Regexp
}

func NewHiddenArrayStringsDetector() *HiddenArrayStringsDetector {
	return &HiddenArrayStringsDetector{
		endpoints: NewEndpointDetector(),
		// http(s), ws(s), ftp(s), mqtt(s) — the schemes the endpoint detector
		// understands; the recovered text is array data, so anchor on scheme.
		urlRe:   regexp.MustCompile(`(?i)(?:https?|ftps?|wss?|mqtts?)://[^\s'"<>\\\x00]+`),
		emailRe: regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`),
	}
}

func (d *HiddenArrayStringsDetector) Name() string { return "hidden_array_strings" }

// ── Detection ────────────────────────────────────────────────────────────────

func (d *HiddenArrayStringsDetector) Detect(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	// ".array-data" is a smali-grammar construct; the dex → IR pipeline emits
	// every class as a virtual smali job, so FileTypeSmali covers all DEX code.
	if ctx.FileType != types.FileTypeSmali {
		return
	}
	if bytes.Contains(ctx.ContentLower, []byte(".array-data")) {
		d.detectHiddenArrays(ctx, analysis)
	}
	// Plaintext contact recovery: the endpoint detector owns URLs, but no other
	// detector extracts emails, which MobSF parity and C2 triage both want.
	d.detectPlaintextEmails(ctx, analysis)
}

func (d *HiddenArrayStringsDetector) detectHiddenArrays(ctx *FileDetectContext, analysis *types.FileAnalysis) {

	emitted := 0
	seenURLs := make(map[string]struct{}, 4)
	seenEmails := make(map[string]struct{}, 4)
	blocks := 0

	var words []uint64
	width := 0
	blockLine := 0
	inBlock := false

	lineNo := 0
	content := ctx.Content
	for pos := 0; pos < len(content) && emitted < hiddenArrayMaxMatches; {
		lineEnd := bytes.IndexByte(content[pos:], '\n')
		var line []byte
		if lineEnd < 0 {
			line = content[pos:]
			pos = len(content)
		} else {
			line = content[pos : pos+lineEnd]
			pos += lineEnd + 1
		}
		lineNo++

		trimmed := strings.TrimSpace(string(line))
		if inBlock {
			if strings.HasPrefix(trimmed, ".end array-data") {
				if text, encoding := decodeArrayString(width, words); text != "" {
					emitted += d.emitFindings(ctx, analysis, text, encoding, blockLine, seenURLs, seenEmails)
				}
				inBlock = false
				words = words[:0]
			} else if v, ok := parseArrayWord(trimmed); ok {
				if len(words) < hiddenArrayMaxWords {
					words = append(words, v)
				}
			} else if strings.HasPrefix(trimmed, ".array-data") {
				// Unterminated previous block or a nested label; restart cleanly.
				width, blockLine, inBlock = startArrayBlock(trimmed, lineNo)
			}
			continue
		}
		if strings.HasPrefix(trimmed, ".array-data") {
			width, blockLine, inBlock = startArrayBlock(trimmed, lineNo)
			words = words[:0]
			blocks++
			if blocks > hiddenArrayMaxBlocks {
				return
			}
		}
	}
	// A file ending inside an unterminated block: decode what was collected.
	if inBlock && emitted < hiddenArrayMaxMatches {
		if text, encoding := decodeArrayString(width, words); text != "" {
			d.emitFindings(ctx, analysis, text, encoding, blockLine, seenURLs, seenEmails)
		}
	}
}

func startArrayBlock(trimmed string, lineNo int) (width, line int, ok bool) {
	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return 0, lineNo, true
	}
	w, err := strconv.Atoi(fields[1])
	if err != nil || w <= 0 || w > 8 {
		return 0, lineNo, true
	}
	return w, lineNo, true
}

func parseArrayWord(trimmed string) (uint64, bool) {
	if len(trimmed) < 3 || trimmed[0] != '0' || (trimmed[1] != 'x' && trimmed[1] != 'X') {
		return 0, false
	}
	v, err := strconv.ParseUint(trimmed[2:], 16, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// decodeArrayString turns collected words into text. It tries the encoding the
// element width implies and falls back to plain ASCII for byte arrays.
func decodeArrayString(width int, words []uint64) (string, string) {
	switch width {
	case 1:
		buf := make([]byte, 0, len(words))
		for _, w := range words {
			buf = append(buf, byte(w))
		}
		if text, ok := decodeUTF16LEBytes(buf); ok {
			return text, "UTF-16LE bytes"
		}
		return sanitizeArrayText(string(buf)), "bytes"
	case 2:
		units := make([]uint16, 0, len(words))
		for _, w := range words {
			units = append(units, uint16(w))
		}
		return sanitizeArrayText(string(utf16.Decode(units))), "UTF-16"
	case 4:
		var sb strings.Builder
		for _, w := range words {
			if w > 0x10FFFF {
				return "", ""
			}
			sb.WriteRune(rune(w))
		}
		return sanitizeArrayText(sb.String()), "UTF-32"
	default:
		return "", ""
	}
}

// decodeUTF16LEBytes reports whether a byte array is a UTF-16LE string
// (printable chars with NUL padding at odd offsets — the "new String(bytes,
// UTF_16LE)" hiding trick) and returns the decoded text.
func decodeUTF16LEBytes(buf []byte) (string, bool) {
	if len(buf) < 8 || len(buf)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(buf)/2)
	oddNUL, printable := true, 0
	for i, b := range buf {
		if i%2 == 1 {
			if b != 0 {
				oddNUL = false
			}
			units[i/2] |= uint16(b) << 8
		} else {
			units[i/2] = uint16(b)
			if b >= 0x20 && b < 0x7F {
				printable++
			}
		}
	}
	if !oddNUL || printable*2 < len(buf) {
		return "", false
	}
	text := sanitizeArrayText(string(utf16.Decode(units)))
	if len(text) == 0 {
		return "", false
	}
	return text, true
}

// sanitizeArrayText strips invisible separators (zero-width chars inserted
// between visible runes to break naive matching) from decoded array text.
func sanitizeArrayText(text string) string {
	return hiddenArrayInvisRe.ReplaceAllString(text, "")
}

var hiddenArrayInvisRe = regexp.MustCompile(`[\p{Cf}\p{Mn}\p{Me}]`)

// ── Findings ─────────────────────────────────────────────────────────────────

// emitFindings reuses the plaintext endpoint pipeline on recovered text so a
// hidden C2 URL lands in exactly the same categories, risk scores and report
// sections as a plaintext URL.
func (d *HiddenArrayStringsDetector) emitFindings(
	ctx *FileDetectContext,
	analysis *types.FileAnalysis,
	text, encoding string,
	line int,
	seenURLs, seenEmails map[string]struct{},
) int {
	emitted := 0
	if len(text) < hiddenArrayMinTokenRunes {
		return 0
	}

	for _, raw := range d.urlRe.FindAllString(text, 4) {
		endpoint := normalizeEndpoint(raw)
		if endpoint == "" {
			continue
		}
		host, schemeName, port, path := parseEndpoint(endpoint)
		contextRole := networkrefs.ReferenceOnlyNetworkRole(endpoint)
		if host == "" || contextRole == "" && d.endpoints.shouldSkip(host, path) {
			continue
		}
		if _, dup := seenURLs[endpoint]; dup {
			continue
		}
		seenURLs[endpoint] = struct{}{}

		epType := d.endpoints.classifyEndpoint(host, schemeName, port, path, EndpointTypeBackend)
		category, isCritical, description := d.endpoints.categorize(epType)
		match := newMatch(category, analysis.Path, line, description, endpoint, isCritical)
		if match.Metadata == nil {
			match.Metadata = map[string]string{}
		}
		match.Metadata["title"] = "URL hidden in fill-array-data payload"
		match.Metadata["hidden_payload_encoding"] = encoding
		match.Metadata["host"] = host
		match.Metadata["endpoint_type"] = string(epType)
		match.EvidenceType = "hidden_array_string"
		if contextRole != "" {
			match.Category = types.CategoryNetwork
			match.Severity, match.Score, match.IsCritical = types.SeverityInfo, 0, false
			match.Metadata["network_role"] = contextRole
			match.Metadata["finding_kind"] = "inventory"
			match.Metadata["rule_id"] = "network.context_reference"
			if contextRole == networkrefs.ExternalIPLookupRole {
				match.Metadata["rule_id"] = "network.external_ip_lookup"
			}
			match.Metadata["title"] = contextRole
			analysis.NetworkReferences = append(analysis.NetworkReferences, types.NetworkReference{
				URL: endpoint, Line: line, Source: "Recovered network context", Role: contextRole,
			})
		} else {
			applyEndpointRisk(&match, schemeName, host, epType)
		}
		analysis.Matches = append(analysis.Matches, match)
		emitted++
		if emitted >= hiddenArrayMaxMatches {
			return emitted
		}
	}

	for _, email := range d.emailRe.FindAllString(text, 4) {
		// Escape-residue guard: "u0013android@android.com" is a smali escape
		// sequence (\u0013 control byte) glued to the string by extraction,
		// not part of the address. The AOSP certificate email itself is not
		// an IOC — it signs thousands of benign repacked APKs.
		cleaned := email
		if i := strings.Index(cleaned, "u00"); i >= 0 && i+5 <= len(cleaned) {
			if _, err := strconv.ParseUint(cleaned[i+1:i+5], 16, 16); err == nil {
				cleaned = cleaned[:i] + cleaned[i+5:]
			}
		}
		switch strings.ToLower(cleaned) {
		case "android@android.com", "security@android.com", "android-build@google.com":
			continue
		}
		if networkrefs.IsSSHProtocolIdentifier(cleaned) {
			continue
		}
		if _, dup := seenEmails[email]; dup {
			continue
		}
		seenEmails[email] = struct{}{}
		match := newMatch(types.CategoryEmailAddress, analysis.Path, line,
			"Email address recovered from an array payload; recipients and usage require separate evidence",
			email, false)
		if match.Metadata == nil {
			match.Metadata = map[string]string{}
		}
		match.Metadata["title"] = "Email address hidden in fill-array-data payload"
		match.Metadata["hidden_payload_encoding"] = encoding
		match.EvidenceType = "hidden_array_string"
		analysis.Matches = append(analysis.Matches, match)
		emitted++
		if emitted >= hiddenArrayMaxMatches {
			return emitted
		}
	}
	return emitted
}

// ── Plaintext emails ─────────────────────────────────────────────────────────

const hiddenContactMaxMatches = 6

func (d *HiddenArrayStringsDetector) detectPlaintextEmails(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	if !bytes.Contains(ctx.Content, []byte("@")) {
		return
	}
	emitted := 0
	seen := make(map[string]struct{}, 4)
	lineNo := 0
	for pos := 0; pos < len(ctx.Content); {
		lineEnd := bytes.IndexByte(ctx.Content[pos:], '\n')
		var line []byte
		if lineEnd < 0 {
			line = ctx.Content[pos:]
			pos = len(ctx.Content)
		} else {
			line = ctx.Content[pos : pos+lineEnd]
			pos += lineEnd + 1
		}
		lineNo++
		if !bytes.Contains(line, []byte("@")) {
			continue
		}
		for _, email := range d.emailRe.FindAllString(string(line), 2) {
			if networkrefs.IsSSHProtocolIdentifier(email) {
				continue
			}
			key := strings.ToLower(email)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			match := newMatch(types.CategoryEmailAddress, analysis.Path, lineNo,
				"Email address referenced in code; recipients and usage require separate evidence",
				email, false)
			if match.Metadata == nil {
				match.Metadata = map[string]string{}
			}
			match.Metadata["title"] = "Email address"
			analysis.Matches = append(analysis.Matches, match)
			emitted++
			if emitted >= hiddenContactMaxMatches {
				return
			}
		}
	}
}
