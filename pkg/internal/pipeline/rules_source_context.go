package pipeline

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/rules"
	"mega-analyzer/pkg/internal/types"
)

func newSourceRuleContext() *rules.ConditionContext {
	return &rules.ConditionContext{Facts: make(map[string]bool), Sources: make(map[string]map[string]rules.EvidenceSource)}
}

// Rule inputs come from parsed source, not Match.Text/Context/Pattern. Those
// fields can contain a detector's interpretation and would make rules confirm
// their own prose. Sources also make the exact supporting input reviewable.
func addRuleSource(ctx *rules.ConditionContext, kind, value string, source rules.EvidenceSource) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	if ctx.Sources[kind] == nil {
		ctx.Sources[kind] = make(map[string]rules.EvidenceSource)
	}
	if existing, exists := ctx.Sources[kind][value]; exists {
		// Parsed declaration locations may arrive after a metadata-only XML
		// fallback. Enrich that same source instead of keeping a line-zero
		// witness; a different artifact must not silently replace its owner.
		if kind == "permission" && existing.Line == 0 && source.Line > 0 && sameRuleSourceArtifact(existing.File, source.File) {
			ctx.Sources[kind][value] = source
		}
		return
	}
	ctx.Sources[kind][value] = source
	switch kind {
	case "permission":
		ctx.Permissions = append(ctx.Permissions, value)
	case "api_call":
		ctx.APICalls = append(ctx.APICalls, value)
	case "pattern":
		ctx.Patterns = append(ctx.Patterns, value)
	case "string":
		ctx.Strings = append(ctx.Strings, value)
	case "class":
		ctx.Classes = append(ctx.Classes, value)
	case "method":
		ctx.Methods = append(ctx.Methods, value)
	case "fact":
		ctx.Facts[value] = true
	}
}

func addClassRuleSource(ctx *rules.ConditionContext, class string, source rules.EvidenceSource) {
	addRuleSource(ctx, "class", class, source)
	trimmed := strings.TrimSuffix(strings.TrimPrefix(class, "L"), ";")
	addRuleSource(ctx, "class", strings.ReplaceAll(trimmed, "/", "."), source)
	addRuleSource(ctx, "class", smaliSimpleClass(class), source)
}

func appendFileRuleSources(ctx *rules.ConditionContext, fa *types.FileAnalysis) {
	if fa == nil {
		return
	}
	for _, ref := range fa.NetworkReferences {
		source := rules.EvidenceSource{File: fa.Path, Line: ref.Line, Snippet: ref.Source + " = " + ref.URL}
		addRuleSource(ctx, "string", ref.URL, source)
		addRuleSource(ctx, "pattern", ref.URL, source)
	}
	for _, value := range fa.RecoveredStrings {
		source := rules.EvidenceSource{File: fa.Path, Snippet: value}
		if proof := recoveredEndpointStringSource(fa, value); proof != nil {
			source.Line = proof.SourceLine
			source.Class, source.Method, _ = strings.Cut(proof.SourceMethod, "->")
			source.Method, _, _ = strings.Cut(source.Method, "(")
		}
		addRuleSource(ctx, "string", value, source)
		addRuleSource(ctx, "pattern", value, source)
	}
	if fa.XMLData != nil && strings.EqualFold(filepath.Base(fa.Path), "AndroidManifest.xml") {
		for _, perm := range fa.XMLData.Permissions {
			source := rules.EvidenceSource{File: fa.Path, Snippet: perm}
			// XMLData retains declarations without source offsets. The manifest
			// inventory detector does retain exact tag lines, so use its witness
			// when the extraction directory is no longer available at export.
			for _, match := range fa.Matches {
				if match.Category == types.CategoryManifestPermission && match.Pattern == perm && match.Line > 0 &&
					(source.Line == 0 || match.Line < source.Line) {
					source.Line = match.Line
				}
			}
			addRuleSource(ctx, "permission", perm, source)
		}
	}
	cls := fa.SmaliClass
	if cls == nil {
		return
	}
	source := rules.EvidenceSource{File: fa.Path, Class: cls.Name, Snippet: cls.Name}
	for _, class := range append([]string{cls.Name, cls.PackageName, cls.SuperClass}, cls.Interfaces...) {
		addClassRuleSource(ctx, class, source)
	}
	for _, field := range cls.Fields {
		s := rules.EvidenceSource{File: fa.Path, Line: field.Line, Class: cls.Name, Snippet: field.Name + ":" + field.Type + " = " + field.Value}
		addRuleSource(ctx, "pattern", s.Snippet, s)
		if field.Value != "" {
			addRuleSource(ctx, "string", strings.Trim(field.Value, "\""), s)
		}
	}
	for i := range cls.Methods {
		method := &cls.Methods[i]
		s := rules.EvidenceSource{File: fa.Path, Line: method.LineStart, Class: cls.Name, Method: method.Name, Snippet: method.FullSignature(cls.Name)}
		addRuleSource(ctx, "method", method.Name, s)
		addRuleSource(ctx, "pattern", s.Snippet, s)
		for _, literal := range method.StringConsts {
			w := s
			w.Line, w.Snippet = literal.Line, firstNonEmpty(literal.Raw, literal.Value)
			addRuleSource(ctx, "string", literal.Value, w)
			addRuleSource(ctx, "pattern", literal.Value, w)
		}
		for _, inv := range method.Invokes {
			w := s
			// FullSignature/simpleClass собирают строку через Builder — раньше
			// они вычислялись по 3 раза на каждый invoke (snippet + два значения
			// + pattern), что на больших классах давало лишние мегабайты churn.
			sig := inv.FullSignature()
			simple := smaliSimpleClass(inv.Class)
			w.Line, w.Snippet = inv.Line, firstNonEmpty(inv.Raw, sig)
			for _, value := range []string{inv.Class, inv.Method, sig, simple, simple + "." + inv.Method} {
				addRuleSource(ctx, "api_call", value, w)
			}
			addRuleSource(ctx, "pattern", sig, w)
			addRuleSource(ctx, "method", inv.Method, w)
			addClassRuleSource(ctx, inv.Class, w)
		}
		if w, ok := fileEncryptionWitness(method, fa.Path, cls.Name); ok {
			addRuleSource(ctx, "fact", "crypto.file_encryption_flow", w)
		}
		if w, ok := plaintextCredentialWriteWitness(method, fa.Path, cls.Name); ok {
			addRuleSource(ctx, "fact", "storage.plaintext_credential_write", w)
		}
		if w, ok := hiddenAdvertisingWebViewWitness(method, fa.Path, cls.Name); ok {
			addRuleSource(ctx, "fact", "adware.hidden_webview_ad_url", w)
		}
		if w, ok := advertisingWebViewWitness(method, fa.Path, cls.Name); ok {
			addRuleSource(ctx, "fact", advertisingLoadFact, w)
		}
		if w, ok := webViewLoginContextWitness(method, fa.Path, cls.Name); ok {
			addRuleSource(ctx, "fact", webViewLoginContextFact, w)
		}
		if w, ok := fileNetworkUploadWitness(method, fa.Path, cls.Name); ok {
			addRuleSource(ctx, "fact", "collection.file_to_network_write", w)
		}
	}
}

func sameRuleSourceArtifact(first, second string) bool {
	first = filepath.Clean(strings.ReplaceAll(first, "\\", "/"))
	second = filepath.Clean(strings.ReplaceAll(second, "\\", "/"))
	return first == second
}

func appendManifestRuleSources(ctx *rules.ConditionContext, result *types.AnalysisResult) bool {
	path := filepath.Join(result.TargetDir, "AndroidManifest.xml")
	data, err := os.ReadFile(path)
	if err != nil {
		// Retained manifests also support virtual and already-cleaned scans.
		for filePath, file := range result.Files {
			if canonicalArtifactPath(result.TargetDir, filePath) == "AndroidManifest.xml" && file != nil && file.XMLData != nil && !file.XMLData.ManifestSourceTruncated {
				data = []byte(file.XMLData.ManifestSource)
				break
			}
		}
		if len(data) == 0 {
			return false
		}
	}
	sourcePath := canonicalArtifactPath(result.TargetDir, path)
	appendManifestRuleData(ctx, data, sourcePath)
	return true
}

// Manifest policy facts belong to the APK that declares them. Reuse this
// parser for outer and recovered manifests without mixing their SDK policies.
func appendManifestRuleData(ctx *rules.ConditionContext, data []byte, sourcePath string) {
	for _, declaration := range manifestPermissionSources(data, sourcePath) {
		addRuleSource(ctx, "permission", declaration.Snippet, declaration)
	}
	if manifestDeclaresAccessibilityService(data, sourcePath) {
		addRuleSource(ctx, "fact", "manifest.accessibility_service", rules.EvidenceSource{
			File: sourcePath, Snippet: "manifest declares an accessibility service (BIND_ACCESSIBILITY_SERVICE, an android.accessibilityservice intent-filter or an :accessibility* process)",
		})
	}
	min, target, known := androidSDKPolicy(data)
	if known && (min < 17 || target < 17) {
		addRuleSource(ctx, "fact", "android.legacy_js_bridge", rules.EvidenceSource{File: sourcePath, Snippet: fmt.Sprintf("minSdkVersion=%d; targetSdkVersion=%d", min, target)})
	}
}

func manifestPermissionSources(data []byte, path string) []rules.EvidenceSource {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var out []rules.EvidenceSource
	for {
		offset := decoder.InputOffset()
		token, err := decoder.Token()
		if err == io.EOF {
			return out
		}
		if err != nil {
			return nil
		}
		element, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		switch element.Name.Local {
		case "uses-permission", "uses-permission-sdk-23":
			for _, attr := range element.Attr {
				if attr.Name.Local == "name" && (attr.Name.Space == "http://schemas.android.com/apk/res/android" || attr.Name.Space == "android") && strings.HasPrefix(attr.Value, "android.permission.") {
					out = append(out, rules.EvidenceSource{File: path, Line: bytes.Count(data[:offset], []byte{'\n'}) + 1, Snippet: attr.Value})
				}
			}
		default:
			// Component-level android:permission attributes (receiver/service
			// access guards, e.g. androidx.profileinstaller's DUMP-guarded
			// ProfileInstallReceiver) are NOT requested permissions: mixing
			// them into the permission pool made combo evidence present
			// "android.permission.DUMP" as a requested permission.
			continue
		}
	}
}

// manifestDeclaresAccessibilityService reports manifest-level evidence of an
// accessibility service: the BIND_ACCESSIBILITY_SERVICE component permission,
// an android.accessibilityservice intent-filter action, or an accessibility
// process (android:process=":accessibility_stats" naming pattern). This is
// the only signal that survives packing — the service class itself usually
// lives in the dropped payload.
func manifestDeclaresAccessibilityService(data []byte, path string) bool {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	depth, componentDepth := 0, 0
	inComponent, isService := false, false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return false
		}
		if err != nil {
			return false
		}
		switch t := token.(type) {
		case xml.StartElement:
			depth++
			switch t.Name.Local {
			case "service", "receiver":
				inComponent = true
				isService = t.Name.Local == "service"
				componentDepth = depth
				for _, attr := range t.Attr {
					if attr.Name.Local == "permission" && (attr.Name.Space == "http://schemas.android.com/apk/res/android" || attr.Name.Space == "android") &&
						attr.Value == "android.permission.BIND_ACCESSIBILITY_SERVICE" {
						return true
					}
					if isService && attr.Name.Local == "process" && (attr.Name.Space == "http://schemas.android.com/apk/res/android" || attr.Name.Space == "android") &&
						strings.Contains(strings.ToLower(attr.Value), "accessibility") {
						return true
					}
				}
			case "action":
				if inComponent {
					for _, attr := range t.Attr {
						if attr.Name.Local == "name" && (attr.Name.Space == "http://schemas.android.com/apk/res/android" || attr.Name.Space == "android") &&
							strings.HasPrefix(attr.Value, "android.accessibilityservice.") {
							return true
						}
					}
				}
			}
		case xml.EndElement:
			if inComponent && depth == componentDepth {
				inComponent, isService = false, false
			}
			if depth > 0 {
				depth--
			}
		}
	}
}

// An absent uses-sdk has Android's documented defaults (1; target=min).
// Resource-valued, malformed or nonnumeric declarations stay unknown.
func androidSDKPolicy(data []byte) (min, target int, known bool) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	min, target = 1, 1
	depth, rootSeen, sdkSeen := 0, false, false
	minRaw, targetRaw := "", ""
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, 0, false
		}
		switch item := token.(type) {
		case xml.StartElement:
			depth++
			if depth == 1 {
				if rootSeen || item.Name.Local != "manifest" {
					return 0, 0, false
				}
				rootSeen = true
			}
			if depth != 2 || item.Name.Local != "uses-sdk" {
				continue
			}
			if sdkSeen {
				return 0, 0, false
			}
			sdkSeen = true
			for _, attr := range item.Attr {
				if attr.Name.Space != "http://schemas.android.com/apk/res/android" && attr.Name.Space != "android" {
					continue
				}
				switch attr.Name.Local {
				case "minSdkVersion":
					minRaw = attr.Value
				case "targetSdkVersion":
					targetRaw = attr.Value
				}
			}
		case xml.EndElement:
			depth--
		}
	}
	if !rootSeen {
		return 0, 0, false
	}
	if minRaw != "" {
		var err error
		min, err = strconv.Atoi(minRaw)
		if err != nil || min < 1 {
			return 0, 0, false
		}
	}
	target = min
	if targetRaw != "" {
		var err error
		target, err = strconv.Atoi(targetRaw)
		if err != nil || target < 1 {
			return 0, 0, false
		}
	}
	return min, target, true
}
