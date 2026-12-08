package apkloader

// The script helper parses untrusted source as data. It never invokes WSH,
// JavaScript, Lua, or any recovered executable.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

type JScriptString struct {
	Offset     int      `json:"offset"`
	Line       int      `json:"line"`
	Value      string   `json:"value"`
	Transforms []string `json:"transforms"`
}

type JScriptSignal struct {
	ID     string `json:"id"`
	Offset int    `json:"offset"`
	Line   int    `json:"line"`
	Detail string `json:"detail"`
}

type JScriptStats struct {
	Lines               int `json:"lines"`
	MaxLineBytes        int `json:"max_line_bytes"`
	CommentBytes        int `json:"comment_bytes"`
	JunkIdentifiers     int `json:"junk_identifiers"`
	LongestLiteralBytes int `json:"longest_literal_bytes"`
}

type JScriptAnalysis struct {
	SchemaVersion  int               `json:"schema_version"`
	AnalysisScope  string            `json:"analysis_scope"`
	Kind           string            `json:"kind"`
	Status         string            `json:"status"`
	SourceBytes    int64             `json:"source_bytes"`
	ScannedBytes   int64             `json:"scanned_bytes"`
	SourceSHA256   string            `json:"source_sha256"`
	StringsTotal   int               `json:"strings_total"`
	StringsScanned int               `json:"strings_scanned"`
	Stats          JScriptStats      `json:"stats"`
	Signals        []JScriptSignal   `json:"signals"`
	Artifacts      []json.RawMessage `json:"artifacts"`
	Strings        []JScriptString   `json:"strings"`
	Limitations    []string          `json:"limitations"`
}

// scriptEnginePath supports explicit deployment without a shell or cargo at
// scan time. An explicit invalid override deliberately disables discovery.
func scriptEnginePath() (string, error) {
	if override := os.Getenv("OMNISEC_SCRIPT_ENGINE"); override != "" {
		if !filepath.IsAbs(override) {
			return "", errors.New("OMNISEC_SCRIPT_ENGINE must be an absolute executable path")
		}
		if info, err := os.Stat(override); err == nil && info.Mode().IsRegular() {
			return override, nil
		}
		return "", errors.New("configured Rust script analyzer is unavailable")
	}
	name := "omnisec-script"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates, filepath.Join(dir, name), filepath.Join(dir, "bin", name))
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "bin", name), filepath.Join(cwd, "rust", "target", "release", name))
	}
	for _, path := range candidates {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, nil
		}
	}
	if path, err := exec.LookPath(name); err == nil {
		return path, nil
	}
	return "", errors.New("Rust script analyzer not installed; build rust/crates/omnisec-script or set OMNISEC_SCRIPT_ENGINE")
}

type boundedScriptBuffer struct {
	bytes.Buffer
	limit int
}

func (b *boundedScriptBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		return 0, errors.New("script analyzer output limit exceeded")
	}
	return b.Buffer.Write(p)
}

// ScanJScriptContext returns explicit partial fallback coverage if the Rust
// component is absent. A nonempty outputDir persists source metadata only.
func ScanJScriptContext(ctx context.Context, path, outputDir string) (*JScriptAnalysis, error) {
	data, err := ReadBundleFile(ctx, path)
	if err != nil {
		return nil, err
	}
	fallback := func(reason string) (*JScriptAnalysis, error) {
		a := fallbackJScript(ctx, data, reason)
		if outputDir != "" {
			if err := writeJScriptAnalysis(outputDir, a); err != nil {
				return a, err
			}
		}
		return a, ctx.Err()
	}
	engine, err := scriptEnginePath()
	if err != nil {
		return fallback(err.Error())
	}
	if len(data) > 64<<20 {
		return fallback("Rust script input budget exceeded (64 MiB); literal fallback only")
	}
	input, err := filepath.Abs(path)
	if err != nil {
		return fallback(err.Error())
	}
	dir := outputDir
	if dir == "" {
		dir, err = os.MkdirTemp("", "analyzer_script_data_*")
		if err != nil {
			return fallback(err.Error())
		}
		defer os.RemoveAll(dir)
	} else if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	helperCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(helperCtx, engine, "--source-only", "--input", input, "--output", dir)
	stdout := &boundedScriptBuffer{limit: 16 << 20}
	stderr := &boundedScriptBuffer{limit: 16 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		reason := fmt.Sprintf("Rust script analysis unavailable: %v", err)
		if stderr.Len() > 0 {
			reason += ": " + strings.TrimSpace(stderr.String())
		}
		return fallback(reason)
	}
	var analysis JScriptAnalysis
	if err := json.Unmarshal(stdout.Bytes(), &analysis); err != nil {
		return fallback("Invalid Rust script analysis JSON: " + err.Error())
	}
	if err := validateJScriptAnalysis(ctx, &analysis, data); err != nil {
		return fallback("Invalid Rust script analysis: " + err.Error())
	}
	if outputDir != "" {
		if err := writeJScriptAnalysis(dir, &analysis); err != nil {
			return &analysis, err
		}
	}
	return &analysis, ctx.Err()
}

func writeJScriptAnalysis(dir string, a *JScriptAnalysis) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "script_analysis.json"), data, 0600)
}

func validateJScriptAnalysis(ctx context.Context, a *JScriptAnalysis, source []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	digest := sha256.Sum256(source)
	if a.SchemaVersion != 1 || a.SourceBytes != int64(len(source)) || a.SourceSHA256 != hex.EncodeToString(digest[:]) {
		return errors.New("schema or source hash mismatch")
	}
	if a.AnalysisScope != "source_only" || len(a.Artifacts) != 0 {
		return errors.New("script analyzer must inspect source only and return no embedded artifacts")
	}
	if a.Status != "complete" && a.Status != "partial" {
		return errors.New("invalid analysis status")
	}
	if a.Kind != "jscript" && a.Kind != "javascript" {
		return errors.New("invalid script kind")
	}
	if a.ScannedBytes < 0 || a.ScannedBytes > a.SourceBytes || a.StringsTotal < 0 || a.StringsScanned < 0 || a.StringsScanned > a.StringsTotal || len(a.Strings) > 8192 || len(a.Signals) > 4096 {
		return errors.New("invalid coverage counters")
	}
	if a.Status == "complete" && (a.ScannedBytes != a.SourceBytes || a.StringsScanned != a.StringsTotal) {
		return errors.New("incomplete coverage marked complete")
	}
	return nil
}

var scriptEndpointRE = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[a-z0-9._~-]+(?::[0-9]{1,5})?(?:/[a-z0-9._~!$&'()*+,;=:@%/?#-]*)?`)

// The fallback deliberately performs only a lexical source-literal scan.
// Missing Rust analysis is always reported as partial coverage.
func fallbackJScript(ctx context.Context, data []byte, reason string) *JScriptAnalysis {
	hash := sha256.Sum256(data)
	a := &JScriptAnalysis{SchemaVersion: 1, AnalysisScope: "source_only", Kind: "jscript", Status: "partial", SourceBytes: int64(len(data)), SourceSHA256: hex.EncodeToString(hash[:]), Limitations: []string{reason, "Only source literal inventory available; embedded content is not extracted or analyzed"}}
	line := 1
	canRegex := true
	nextContextCheck := 0
	interrupted := func(at int) bool {
		if at < nextContextCheck {
			return false
		}
		nextContextCheck = at + 64<<10
		a.ScannedBytes = int64(at)
		if err := ctx.Err(); err != nil {
			a.Limitations = append(a.Limitations, err.Error())
			return true
		}
		return false
	}
	for i := 0; i < len(data); {
		if interrupted(i) {
			return a
		}
		if data[i] == '\n' {
			line++
			i++
			continue
		}
		if i+1 < len(data) && data[i] == '/' && (data[i+1] == '/' || data[i+1] == '*') {
			block := data[i+1] == '*'
			i += 2
			for i < len(data) {
				if interrupted(i) {
					return a
				}
				if data[i] == '\n' {
					line++
					if !block {
						i++
						break
					}
				}
				if block && i+1 < len(data) && data[i] == '*' && data[i+1] == '/' {
					i += 2
					break
				}
				i++
			}
			continue
		}
		if data[i] == '/' && canRegex {
			end := scriptRegexEnd(data, i)
			line += bytes.Count(data[i:end], []byte{'\n'})
			i = end
			canRegex = false
			continue
		}
		if scriptIdentifierStart(data[i]) {
			start := i
			for i < len(data) && (scriptIdentifierStart(data[i]) || data[i] >= '0' && data[i] <= '9') {
				i++
			}
			canRegex = false
			if i-start <= 32 {
				switch string(data[start:i]) {
				case "return", "throw", "case", "delete", "void", "typeof", "yield", "await", "in", "instanceof":
					canRegex = true
				}
			}
			continue
		}
		if data[i] != '\'' && data[i] != '"' {
			switch data[i] {
			case ' ', '\t', '\r', '\v', '\f':
			case '=', '(', '[', '{', ':', ',', '!', '?', ';', '+', '-', '*', '%', '&', '|', '^', '~', '<', '>':
				canRegex = true
			default:
				canRegex = false
			}
			i++
			continue
		}
		quote, start, sourceLine := data[i], i, line
		i++
		var value []byte
		closed := false
		for i < len(data) {
			if interrupted(i) {
				return a
			}
			b := data[i]
			i++
			if b == quote {
				closed = true
				break
			}
			if b == '\n' {
				line++
			}
			if b == '\\' && i < len(data) {
				b = data[i]
				i++
				if b == '\n' {
					line++
					continue
				}
				if b == 'n' {
					b = '\n'
				}
				if b == 'r' {
					b = '\r'
				}
				if b == 't' {
					b = '\t'
				}
			}
			if len(value) < 513 {
				value = append(value, b)
			}
		}
		a.StringsTotal++
		if closed {
			a.StringsScanned++
		}
		if closed && len(value) <= 512 && len(a.Strings) < 4096 {
			a.Strings = append(a.Strings, JScriptString{Offset: start, Line: sourceLine, Value: string(value)})
		}
		a.ScannedBytes = int64(i)
		canRegex = false
	}
	if ctx.Err() == nil {
		a.ScannedBytes = int64(len(data))
	}
	return a
}

func JScriptFindings(a *JScriptAnalysis, path string) []types.ArtifactFinding {
	if a == nil {
		return nil
	}
	var out []types.ArtifactFinding
	seen := map[string]bool{}
	add := func(f types.ArtifactFinding) {
		key := f.Reason + "|" + f.Payload
		if !seen[key] {
			seen[key] = true
			out = append(out, f)
		}
	}
	addURL := func(value, origin string, line int) {
		for _, endpoint := range scriptEndpointRE.FindAllString(value, -1) {
			if bundleDocumentationURL(endpoint) {
				continue
			}
			add(types.ArtifactFinding{Path: path, Line: line, Severity: types.SeverityInfo, Reason: "[WSH/JScript] URL reference (runtime use unverified): " + endpoint, Payload: endpoint, Stages: []string{"jscript", "endpoint", "inventory"}, Evidence: []finding.Evidence{finding.NewEvidence("static_reference", origin, value, finding.Location{File: path, Line: line})}})
		}
	}
	for _, s := range a.Strings {
		addURL(s.Value, "Source string literal", s.Line)
	}
	hasSave, hasRun := false, false
	for _, signal := range a.Signals {
		if signal.ID == "wsh.save_file" {
			hasSave = true
		}
		if signal.ID == "wsh.run" {
			hasRun = true
		}
		proof, _ := json.Marshal(signal)
		severity := types.SeverityInfo
		if strings.HasPrefix(signal.ID, "script.") {
			severity = types.SeverityLow
		}
		add(types.ArtifactFinding{Path: path, Line: signal.Line, Severity: severity, Reason: "[WSH/JScript] " + signal.Detail, Payload: string(proof), Stages: []string{"jscript", signal.ID, "static-reference"}})
	}
	if a.Kind == "jscript" && hasSave && hasRun {
		add(types.ArtifactFinding{Path: path, Severity: types.SeverityMedium, Reason: "[WSH/JScript] File-write and process-launch API references in the same source", Payload: "SaveToFile and Run references; receiver binding, reachability, and execution are unverified. Embedded content was not extracted or analyzed.", Stages: []string{"jscript", "source-api-pattern", "static-reference"}})
	}

	return out
}
