package pipeline

import (
	"fmt"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

// The real-world sample stores its C2 URL as ".array-data 2" with one 16-bit
// UTF-16 word per line — none of the bytes form a plaintext "https://" run in
// the APK. hiddenArrayBlockWords reproduces that layout for a test string.
func hiddenArrayBlockWords(text string) string {
	var sb strings.Builder
	sb.WriteString(".array-data 2\n")
	for _, r := range text {
		sb.WriteString(fmt.Sprintf("        0x%04x\n", r))
	}
	sb.WriteString("    .end array-data")
	return sb.String()
}

func runHiddenArrayDetector(t *testing.T, content string) []types.Match {
	t.Helper()
	d := NewHiddenArrayStringsDetector()
	ctx := &FileDetectContext{
		Content:      []byte(content),
		ContentLower: []byte(strings.ToLower(content)),
		FileType:     types.FileTypeSmali,
	}
	analysis := &types.FileAnalysis{Path: "smali/com/prpxl/facpx/Bfesetyyd.smali"}
	d.Detect(ctx, analysis)
	return analysis.Matches
}

func TestHiddenArrayStringsRecoversUTF16URL(t *testing.T) {
	const c2 = "https://www.apkbaby168.cc/s/H87B-VX0HAI-6XCD2/a"
	content := `
.method public hidden()V
    fill-array-data v0, :array_0
    return-void
    :array_0
` + hiddenArrayBlockWords(c2) + `
.end method
`
	matches := runHiddenArrayDetector(t, content)
	var found bool
	for _, match := range matches {
		if match.Category == types.CategoryNetworkEndpoint || match.Category == types.CategorySuspiciousURL {
			if match.Pattern == c2 {
				found = true
				if match.Metadata["hidden_payload_encoding"] != "UTF-16" {
					t.Fatalf("expected UTF-16 encoding label, got %q", match.Metadata["hidden_payload_encoding"])
				}
				if match.EvidenceType != "hidden_array_string" {
					t.Fatalf("expected hidden_array_string evidence type, got %q", match.EvidenceType)
				}
			}
		}
	}
	if !found {
		t.Fatalf("hidden C2 URL %q was not recovered; matches: %+v", c2, matches)
	}
}

func TestHiddenArrayStripsInvisibleSeparators(t *testing.T) {
	// The sample's app label hides variation selectors between runes; apply the
	// same trick to a URL so a naive match would fail without the strip pass.
	const plain = "https://www.apkbaby168.cc/s/H87B-VX0HAI-6XCD2/b"
	var hidden strings.Builder
	for _, r := range plain {
		hidden.WriteRune(r)
		hidden.WriteRune('\uFE0F') // variation selector-1
	}
	content := hiddenArrayBlockWords(hidden.String())
	matches := runHiddenArrayDetector(t, content)
	found := false
	for _, match := range matches {
		if match.Pattern == plain {
			found = true
		}
	}
	if !found {
		t.Fatalf("obfuscated URL %q was not recovered after stripping invisible separators; matches: %+v", plain, matches)
	}
}

func TestHiddenArrayRecoversEmail(t *testing.T) {
	content := hiddenArrayBlockWords("drop.mail@example.com")
	matches := runHiddenArrayDetector(t, content)
	found := false
	for _, match := range matches {
		if match.Category == types.CategoryEmailAddress && match.Pattern == "drop.mail@example.com" {
			found = true
		}
	}
	if !found {
		t.Fatalf("hidden email was not recovered; matches: %+v", matches)
	}
}

func TestHiddenArrayIgnoresNonTextAndSkipsNonSmali(t *testing.T) {
	// Binary-looking data must not produce findings.
	binary := ".array-data 1\n"
	for i := 0; i < 64; i++ {
		binary += fmt.Sprintf("        0x%02x\n", (i*37)%256)
	}
	binary += "    .end array-data"
	if matches := runHiddenArrayDetector(t, binary); len(matches) != 0 {
		t.Fatalf("binary array produced findings: %+v", matches)
	}

	// The .array-data grammar is smali-specific; other file types are skipped
	// even when the marker is present in their bytes.
	d := NewHiddenArrayStringsDetector()
	ctx := &FileDetectContext{
		Content:      []byte(".array-data 2\n"),
		ContentLower: []byte(".array-data 2\n"),
		FileType:     types.FileTypeNative,
	}
	analysis := &types.FileAnalysis{Path: "lib/arm64-v8a/libnative.so"}
	d.Detect(ctx, analysis)
	if len(analysis.Matches) != 0 {
		t.Fatalf("native content produced findings: %+v", analysis.Matches)
	}
}
