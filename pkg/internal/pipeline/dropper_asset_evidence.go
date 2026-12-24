package pipeline

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

var updateBridgeRE = regexp.MustCompile(`(?i)window\s*\.\s*[a-z_$][a-z0-9_$]*\s*\.\s*(?:onupdate[a-z0-9_$]*|startinstall[a-z0-9_$]*)\s*\(`)

// A logo is evidence of branding only, never an independent malware verdict.
var storeBrandAssetHashes = map[string]string{
	"48a59feb4aa446c3c6c6343dc5163e127b4cf4609fbbbe4bdd1dcf3f0e5dc895": "Google Play logo",
}

func fakeStoreAssetMarkers(result *types.AnalysisResult, code string) ([]string, string) {
	if result.TargetDir == "" {
		return nil, ""
	}
	var html, location string
	logo := ""
	count, total := 0, 0
	_ = filepath.WalkDir(filepath.Join(result.TargetDir, "assets"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if count >= 128 || total >= 2<<20 {
			return filepath.SkipAll
		}
		if !d.Type().IsRegular() {
			return nil
		}
		count++
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".html" && ext != ".htm" && ext != ".png" {
			return nil
		}
		data, err := readEmbeddedCodeFile(path, 256<<10)
		if err != nil {
			return nil
		}
		total += len(data)
		if ext == ".png" {
			if name := storeBrandAssetHashes[fmt.Sprintf("%x", sha256.Sum256(data))]; name != "" {
				logo = name
			}
			return nil
		}
		text := strings.ToLower(string(data))
		if updateBridgeRE.Match(data) || strings.Contains(text, "installer-screen") {
			html += "\n" + text
			if location == "" {
				rel, _ := filepath.Rel(result.TargetDir, path)
				location = filepath.ToSlash(rel)
			}
		}
		return nil
	})
	if html == "" {
		return nil, ""
	}
	bindings := 0
	for _, marker := range []string{"fragmentforyoubinding", "fragmenttopchartsbinding", "fragmentcategoriesbinding", "fragmenteditorschoicebinding", "activityappdetailbinding"} {
		if strings.Contains(code, marker) {
			bindings++
		}
	}
	brand := strings.Contains(html, "google play") || strings.Contains(html, "play protect") || logo != "" || bindings >= 3
	if !brand {
		return nil, ""
	}
	markers := []string{"asset HTML installer UI / Android update bridge in " + location}
	if logo != "" {
		markers = append(markers, "SHA-256 matched "+logo+" asset (branding only)")
	}
	if bindings >= 3 {
		markers = append(markers, fmt.Sprintf("%d Play Store-style ViewBinding classes", bindings))
	}
	return markers, location
}

func reflectiveInstallerLocation(result *types.AnalysisResult) string {
	if !requestInstallPermissionDeclared(result) {
		return ""
	}
	_, unattended := declaredAPKPermission(result, "android.permission.UPDATE_PACKAGES_WITHOUT_USER_ACTION")
	for _, path := range sortedFilePaths(result) {
		file := result.Files[path]
		if file == nil || file.SmaliClass == nil || file.IsLibrary {
			continue
		}
		var text strings.Builder
		invoke, broadcast := false, false
		for _, method := range file.SmaliClass.Methods {
			for _, value := range boundedMethodArrayStrings(&method) {
				text.WriteString(strings.ToLower(value))
				text.WriteByte('\n')
			}
			for _, literal := range method.StringConsts {
				text.WriteString(strings.ToLower(literal.Value))
				text.WriteByte('\n')
			}
			for _, call := range method.Invokes {
				class := serviceClassDescriptor(call.Class)
				invoke = invoke || (class == "java/lang/reflect/Method" && call.Method == "invoke")
				broadcast = broadcast || (class == "android/app/PendingIntent" && call.Method == "getBroadcast")
			}
		}
		value := text.String()
		installer := strings.Contains(value, "android.content.pm.packageinstaller") || strings.Contains(value, "android/content/pm/packageinstaller")
		operation := strings.Contains(value, "createsession") || strings.Contains(value, "opensession")
		if installer && operation && invoke && (unattended || broadcast) {
			return path
		}
	}
	return ""
}

func boundedMethodArrayStrings(method *types.SmaliMethod) []string {
	var out []string
	var words []uint64
	width, blocks := 0, 0
	for _, line := range method.Body {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, ".array-data") {
			blocks++
			if blocks > 128 {
				break
			}
			width, _, _ = startArrayBlock(line, 0)
			words = nil
		} else if strings.HasPrefix(line, ".end array-data") {
			if value, _ := decodeArrayString(width, words); value != "" {
				out = append(out, value)
			}
			width = 0
		} else if width > 0 && len(words) < 8192 {
			if value, ok := parseArrayWord(line); ok {
				words = append(words, value)
			}
		}
	}
	return out
}
