package apkloader

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestDetectNativeCrackPoints_Strings(t *testing.T) {
	// A raw blob (not a real ELF/PE/Mach-O): only the string-symbol path runs,
	// which is exactly the Rust-free coverage we want to guarantee.
	var buf bytes.Buffer
	buf.WriteString("padding\x00")
	buf.WriteString("/system/bin/su\x00")
	buf.WriteString("ptrace\x00")
	buf.WriteString("nothing-interesting\x00")

	points := DetectNativeCrackPoints(buf.Bytes(), "libfoo.so")
	var root, tamper bool
	for _, p := range points {
		artifact := crackPointArtifact(p, "native")
		if artifact.Severity != types.SeverityInfo || p.Confidence >= 0.5 || p.Suggestion != "" ||
			!strings.HasPrefix(artifact.Reason, "Native protection string [") {
			t.Errorf("raw string was presented as a crack point: %+v / %+v", p, artifact)
		}
		switch p.Category {
		case "root":
			root = true
		case "tamper":
			tamper = true
		}
		if p.Location.File != "libfoo.so" {
			t.Errorf("unexpected file %q", p.Location.File)
		}
	}
	if !root {
		t.Error("expected a root crack point for /system/bin/su")
	}
	if !tamper {
		t.Error("expected a tamper crack point for ptrace")
	}
}

func TestNativeSecretFindings(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("prefix\x00")
	buf.WriteString("AKIA1B2C3D4E5F6G7H8J\x00")
	data := buf.Bytes()

	masked := NativeSecretFindings(data, "libfoo.so", false, true)
	if len(masked) == 0 {
		t.Fatal("expected an embedded-secret finding for the AWS key")
	}
	for _, f := range masked {
		if f.Payload == "AKIA1B2C3D4E5F6G7H8J" {
			t.Error("secret must be masked in the finding payload")
		}
		if f.PayloadFull != "" {
			t.Error("PayloadFull must stay empty when reveal is false")
		}
	}

	revealed := NativeSecretFindings(data, "libfoo.so", true, true)
	var sawFull bool
	for _, f := range revealed {
		if f.PayloadFull == "AKIA1B2C3D4E5F6G7H8J" {
			sawFull = true
		}
	}
	if !sawFull {
		t.Error("expected PayloadFull to carry the unmasked secret when reveal is true")
	}
}

func TestNativeCredentialHeaderNameIsNotASecret(t *testing.T) {
	data := []byte("authorization\x00x-refresh-token\x00x-refresh-token: Qzx0Y5JHxM9n4Wqz7rA1\x00")
	for _, hit := range NativeSecretFindings(data, "libtest.so", true, false) {
		if hit.PayloadFull == "x-refresh-token" {
			t.Fatalf("found header name as an embedded credential: %+v", hit)
		}
	}
}

// TestNativeSecretFindings_NumericPin covers the short-PIN heuristic: a bare
// digit run near a credential keyword ("password:") is Medium (matching the
// Rust scan_numeric_candidates severity policy); the same shape far from any
// keyword is inventory (Info), because a numeric literal alone is not a
// credential.
func TestNativeSecretFindings_NumericPin(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("password:\x00")
	buf.WriteString("1234\x00")
	buf.WriteString(strings.Repeat("A", 200) + "\x00") // pushes "5678" outside the ±48-byte window
	buf.WriteString("5678\x00")
	data := buf.Bytes()

	findings := NativeSecretFindings(data, "libfoo.so", false, true)

	var gotMedium, gotInfo bool
	for _, f := range findings {
		if !strings.Contains(f.Reason, "PIN/password") {
			continue
		}
		switch f.Severity {
		case types.SeverityMedium:
			gotMedium = true
		case types.SeverityInfo:
			gotInfo = true
		}
	}
	if !gotMedium {
		t.Error("expected a Medium numeric-PIN finding near the \"password:\" keyword")
	}
	if !gotInfo {
		t.Error("expected an Info numeric-literal finding with no nearby keyword")
	}
}

// TestNativeSecretFindings_NumericPinSkippedWhenRustRan covers the dedup fix:
// when includeNumericPin is false (Rust scan-native already covered the
// signal), the pure-Go fallback must not also emit numeric-PIN findings.
func TestNativeSecretFindings_NumericPinSkippedWhenRustRan(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("password:\x00")
	buf.WriteString("1234\x00")
	data := buf.Bytes()

	findings := NativeSecretFindings(data, "libfoo.so", false, false)
	for _, f := range findings {
		if strings.Contains(f.Reason, "PIN/password") {
			t.Errorf("expected no numeric-PIN finding when includeNumericPin=false, got: %+v", f)
		}
	}
}

// TestNativeSecretFindings_PlaceholderSuppressed covers the fpfilter reuse:
// llmkeys.Classify treats "@string/api_key_..." as a high-confidence secret
// (it contains the "api_key" credential indicator), but the value is really
// an Android resource reference — fpfilter's placeholder heuristic (which
// recognizes "@string/"/"@android:" as resource markers, unlike llmkeys)
// should suppress it before it becomes a finding.
func TestNativeSecretFindings_PlaceholderSuppressed(t *testing.T) {
	const resourceRef = "@string/api_key_9f8e7d6c5b4a"
	var buf bytes.Buffer
	buf.WriteString("noise\x00")
	buf.WriteString(resourceRef + "\x00")
	data := buf.Bytes()

	findings := NativeSecretFindings(data, "libfoo.so", true, true)
	for _, f := range findings {
		if f.PayloadFull == resourceRef {
			t.Errorf("expected fpfilter to suppress the Android resource-reference placeholder, got finding: %+v", f)
		}
	}
}

// The MSVC CRT imports IsDebuggerPresent itself (crash handling), so a
// lone PE import must not present as a HIGH anti-debug crack point.
func TestSolePEDebuggerImportDowngradedToInventory(t *testing.T) {
	points := []types.CrackPoint{{
		Method: "IsDebuggerPresent:KERNEL32.dll", Category: "debug",
		Confidence: 0.90, Suggestion: "Neutralise the anti-debug check", PatchRisk: "medium",
		Evidence: []string{"symbol kind: import"},
	}}
	got := downgradeSolePEDebuggerImport(points)
	if len(got) != 1 || got[0].Confidence > 0.35 {
		t.Fatalf("sole PE debugger import not downgraded: %+v", got)
	}
	if !isNativeProtectionString(got[0]) {
		t.Fatalf("downgraded point must render as inventory: %+v", got[0])
	}
	artifact := crackPointArtifact(got[0], "native")
	if artifact.Severity != types.SeverityInfo {
		t.Fatalf("downgraded artifact severity=%s want info", artifact.Severity)
	}

	// Corroborating anti-debug API keeps the gate at full confidence.
	corroborated := []types.CrackPoint{
		{Method: "IsDebuggerPresent:KERNEL32.dll", Category: "debug", Confidence: 0.90, Suggestion: "Neutralise", Evidence: []string{"symbol kind: import"}},
		{Method: "CheckRemoteDebuggerPresent:KERNEL32.dll", Category: "debug", Confidence: 0.85, Evidence: []string{"symbol kind: import"}},
	}
	got = downgradeSolePEDebuggerImport(corroborated)
	if got[0].Confidence != 0.90 || isNativeProtectionString(got[0]) {
		t.Fatalf("corroborated debugger import was downgraded: %+v", got[0])
	}
}

func TestNativeImportIsDebuggerPresentSoleIsInventory(t *testing.T) {
	report := &NativeScanReport{}
	scanNativeImports(report, []string{"IsDebuggerPresent:KERNEL32.dll"})
	var sole *NativeFinding
	for i := range report.Findings {
		if report.Findings[i].ID == "import-IsDebuggerPresent" {
			sole = &report.Findings[i]
		}
	}
	if sole == nil {
		t.Fatal("IsDebuggerPresent import finding missing")
	}
	if sole.Severity != "info" || sole.Category != "inventory" {
		t.Fatalf("sole import must be info inventory, got %+v", sole)
	}

	report = &NativeScanReport{}
	scanNativeImports(report, []string{"IsDebuggerPresent:KERNEL32.dll", "CheckRemoteDebuggerPresent:KERNEL32.dll"})
	for i := range report.Findings {
		if report.Findings[i].ID == "import-IsDebuggerPresent" && report.Findings[i].Severity == "info" {
			t.Fatalf("corroborated import was downgraded: %+v", report.Findings[i])
		}
	}
}

func TestDetectNativeCrackPoints_Empty(t *testing.T) {
	if got := DetectNativeCrackPoints(nil, "x"); got != nil {
		t.Errorf("nil data should yield no crack points, got %v", got)
	}
}

// TestNativeSecretFindings_NumericPinCap covers the report-size guardrail:
// a binary dense with standalone digit runs must stop emitting numeric-PIN
// findings at maxNumericPinFindings and instead note how many were skipped.
func TestNativeSecretFindings_NumericPinCap(t *testing.T) {
	var buf bytes.Buffer
	for i := 0; i < maxNumericPinFindings+5; i++ {
		buf.WriteString("\x00")
		// 4-digit values with >=3 distinct digits are candidates; 3-digit
		// runs and low-diversity literals are filtered before the cap.
		fmt.Fprintf(&buf, "%04d", 1023+i)
	}
	data := buf.Bytes()

	findings := NativeSecretFindings(data, "libfoo.so", false, true)

	var pinCount int
	var sawTruncationNote bool
	for _, f := range findings {
		switch {
		case strings.Contains(f.Reason, "PIN/password"):
			pinCount++
		case strings.Contains(f.Reason, "omitted to keep the report readable"):
			sawTruncationNote = true
		}
	}
	if pinCount > maxNumericPinFindings {
		t.Errorf("expected at most %d numeric-PIN findings, got %d", maxNumericPinFindings, pinCount)
	}
	if !sawTruncationNote {
		t.Error("expected a truncation note when candidates exceed the cap")
	}
}
