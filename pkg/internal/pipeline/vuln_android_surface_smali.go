package pipeline

import (
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

type VulnAndroidSurfaceDetector struct{}

func NewVulnAndroidSurfaceDetector() *VulnAndroidSurfaceDetector {
	return &VulnAndroidSurfaceDetector{}
}

func (*VulnAndroidSurfaceDetector) Name() string { return "vuln_android_surface" }
func (*VulnAndroidSurfaceDetector) SupportsFile(fileType types.FileType, _ string) bool {
	// Keep eligibility type-based: the detector index probes a fixed set of
	// sample paths, which does not include HTML. Filter the extension below.
	return fileType == types.FileTypeSmali || fileType == types.FileTypeText
}

func (*VulnAndroidSurfaceDetector) Detect(ctx *FileDetectContext, analysis *types.FileAnalysis) {
	if ctx == nil || analysis == nil {
		return
	}
	if ctx.FileType == types.FileTypeText {
		path := strings.ToLower(analysis.Path)
		if strings.HasSuffix(path, ".html") || strings.HasSuffix(path, ".htm") {
			detectPaymentHTMLBridge(ctx, analysis)
			detectPaymentPINSubmission(ctx, analysis)
		}
		return
	}
	if ctx.Class == nil {
		return
	}
	contentStr := string(ctx.Content)
	detectJSBridgeInventory(ctx.Class, contentStr, analysis)
	detectProviderOpenFile(ctx.Class, contentStr, analysis)
}

func detectJSBridgeInventory(class *types.SmaliClass, content string, analysis *types.FileAnalysis) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i := range class.Methods {
		method := &class.Methods[i]
		methodLines := extractMethodLines(method, lines)
		if !hasJavascriptInterfaceAnnotationInLines(methodLines) {
			continue
		}
		caps := bridgeCapabilitiesFromMethodLines(methodLines)
		pattern := "@JavascriptInterface exposed (native callees require review)"
		description := "JavaScript bridge method " + method.Name + " is callable from WebView content."
		severity := types.SeverityMedium
		critical := false
		confidence := "medium"
		// Google Mobile Ads' tagging-library bridge exposes only read-only
		// signal getters to ad WebViews. In R8 builds the class is renamed
		// (e.g. p1.a) but the method names survive; without a recognized
		// native capability these are SDK inventory, not a medium bridge risk.
		if len(caps) == 0 && isGMATaggingBridgeGetter(method.Name) {
			severity = types.SeverityInfo
			confidence = "high"
			description += " Known Google Mobile Ads tagging-library signal getter; no native capability observed in this method."
		}
		if len(caps) > 0 {
			pattern = "@JavascriptInterface exposed: " + strings.Join(caps, ", ")
			description += " Native capabilities: " + strings.Join(caps, ", ") + "."
			severity = types.SeverityHigh
			critical = containsAny(caps, "command execution", "reflection", "file write")
			if critical {
				severity = types.SeverityCritical
			}
			confidence = "high"
		}
		match := newMatch(types.CategoryWebViewJSBridge, analysis.Path, method.LineStart, description, pattern, critical)
		match.Severity = severity
		match.Confidence = confidence
		match.ClassName = class.Name
		match.MethodName = method.Name
		match.EvidenceType = "smali_annotation_capability"
		match.Explanation = &finding.Explanation{Status: "observation", Summary: description,
			Limitations: []string{"Only recognized calls in this method body are classified; delegated helpers, argument data flow and JavaScript caller trust require separate review. Absence of a recognized capability does not establish safety."}}
		analysis.Matches = append(analysis.Matches, match)
	}
}

// isGMATaggingBridgeGetter identifies the read-only @JavascriptInterface
// getters of the Google Mobile Ads TaggingLibraryJsInterface.
func isGMATaggingBridgeGetter(name string) bool {
	switch name {
	case "getClickSignals", "getClickSignalsWithTimeout",
		"getViewSignals", "getViewSignalsWithTimeout",
		"getQueryInfo":
		return true
	}
	return false
}

func extractMethodLines(method *types.SmaliMethod, lines []string) []string {
	start := method.LineStart - 1
	end := method.LineEnd
	if start >= 0 && end > start && end <= len(lines) {
		return lines[start:end]
	}
	inMethod := false
	var methodLines []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, ".method ") && strings.Contains(line, method.Name) {
			inMethod = true
			methodLines = append(methodLines, line)
			continue
		}
		if inMethod {
			methodLines = append(methodLines, line)
			if trimmed == ".end method" {
				break
			}
		}
	}
	return methodLines
}

func hasJavascriptInterfaceAnnotationInLines(methodLines []string) bool {
	for _, line := range methodLines {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "javascriptinterface;") || strings.Contains(lower, "@javascriptinterface") {
			return true
		}
	}
	return false
}

func bridgeCapabilitiesFromMethodLines(methodLines []string) []string {
	caps := make(map[string]struct{})

	for _, line := range methodLines {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "runtime;->exec") || strings.Contains(lower, "processbuilder") || strings.Contains(lower, "runtime.exec") {
			caps["command execution"] = struct{}{}
		}
		if strings.Contains(lower, "fileoutputstream") || strings.Contains(lower, "filewriter") || strings.Contains(lower, "openfileoutput") || strings.Contains(lower, "randomaccessfile") {
			caps["file write"] = struct{}{}
		}
		if strings.Contains(lower, "fileinputstream") || strings.Contains(lower, "filereader") || strings.Contains(lower, "openfileinput") {
			caps["file read"] = struct{}{}
		}
		if strings.Contains(lower, "execsql") || strings.Contains(lower, "rawquery") || strings.Contains(lower, "sqlitedatabase") {
			caps["database access"] = struct{}{}
		}
		if strings.Contains(lower, "method;->invoke") || strings.Contains(lower, "class;->forname") || strings.Contains(lower, "getdeclaredmethod") {
			caps["reflection"] = struct{}{}
		}
		if strings.Contains(lower, "webview;->loadurl") || strings.Contains(lower, "webview;->posturl") {
			caps["web navigation"] = struct{}{}
		}
		if strings.Contains(lower, "httpurlconnection") || strings.Contains(lower, "okhttpclient") {
			caps["network"] = struct{}{}
		}
		if strings.Contains(lower, "smsmanager;->send") {
			caps["SMS sending"] = struct{}{}
		}
		if strings.Contains(lower, "telephonymanager;->sendussdrequest") || strings.Contains(lower, "android.intent.action.call") {
			caps["telephony call or USSD"] = struct{}{}
		}
		if strings.Contains(lower, "databasereference;->setvalue") || strings.Contains(lower, "databasereference;->updatechildren") {
			caps["Firebase database write"] = struct{}{}
		}
	}

	out := make([]string, 0, len(caps))
	for cap := range caps {
		out = append(out, cap)
	}
	sort.Strings(out)
	return out
}

func detectProviderOpenFile(class *types.SmaliClass, content string, analysis *types.FileAnalysis) {
	if !isContentProviderClass(class) {
		return
	}
	for i := range class.Methods {
		method := &class.Methods[i]
		if method.Name != "openFile" && method.Name != "openAssetFile" && method.Name != "openTypedAssetFile" {
			continue
		}
		if method.Access.IsNative() || method.Access.IsAbstract() || !strings.HasPrefix(method.Params, "Landroid/net/Uri;") {
			continue
		}
		// An interface name does not establish its implementation's guard.
		// Resolve delegated validation after all classes have been indexed,
		// using the same evidence for stock and obfuscated FileProviders.
		match := newMatch(types.CategoryExportedComponent, analysis.Path, method.LineStart,
			"ContentProvider "+method.Name+" consumes a caller-controlled Uri without a recognized canonical-path or segment validation guard (CWE-22).",
			"provider openFile path traversal: missing canonical-path validation", false)
		match.Severity = types.SeverityHigh
		match.Confidence = "medium"
		match.ClassName = class.Name
		match.MethodName = method.Name
		match.EvidenceType = "smali_provider_entrypoint"
		analysis.Matches = append(analysis.Matches, match)
	}
}

// declaredProviderComponents lists every provider class named in the
// manifest (exported or not). A provider-shaped class absent from this set
// is dead SDK code the platform cannot reach as a provider.
func declaredProviderComponents(result *types.AnalysisResult) map[string]bool {
	manifest := retainedAPKManifest(result)
	if manifest == nil {
		return nil
	}
	components := make(map[string]bool, len(manifest.Providers))
	for _, component := range manifest.Providers {
		name := component.Name
		if name == "" {
			continue
		}
		if strings.HasPrefix(name, ".") {
			name = manifest.Package + name
		} else if !strings.Contains(name, ".") {
			name = manifest.Package + "." + name
		}
		components[serviceClassDescriptor(name)] = true
	}
	return components
}

func explicitlyPrivateProviders(result *types.AnalysisResult) map[string]bool {
	manifest := retainedAPKManifest(result)
	if manifest == nil {
		return nil
	}
	return explicitlyPrivateComponents(manifest.Package, manifest.Providers)
}

func retainedAPKManifest(result *types.AnalysisResult) *axml.Manifest {
	for path, file := range result.Files {
		if file == nil || file.XMLData == nil || file.XMLData.ManifestSource == "" || file.XMLData.ManifestSourceTruncated ||
			canonicalArtifactPath(result.TargetDir, path) != "AndroidManifest.xml" {
			continue
		}
		manifest, err := bridgeDecodeManifest([]byte(file.XMLData.ManifestSource))
		if err != nil || manifest == nil {
			continue
		}
		return manifest
	}
	return nil
}

func explicitlyPrivateComponents(pkg string, declared []axml.Component) map[string]bool {
	components := make(map[string]bool, len(declared))
	for _, component := range declared {
		name := component.Name
		if name == "" {
			continue
		}
		if strings.HasPrefix(name, ".") {
			name = pkg + name
		} else if !strings.Contains(name, ".") {
			name = pkg + "." + name
		}
		class := serviceClassDescriptor(name)
		private := component.Exported != nil && !*component.Exported
		if previous, exists := components[class]; exists {
			private = previous && private
		}
		components[class] = private
	}
	return components
}

func isContentProviderClass(class *types.SmaliClass) bool {
	value := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(class.SuperClass), "l"), ";")
	value = strings.ReplaceAll(value, "/", ".")
	return value == "android.content.contentprovider"
}

func moveResultObjectRegister(line string) (string, bool) {
	fields := strings.Fields(line)
	if len(fields) != 2 || fields[0] != "move-result-object" {
		return "", false
	}
	return strings.TrimSuffix(fields[1], ","), true
}

func containsAny(values []string, wanted ...string) bool {
	for _, value := range values {
		for _, candidate := range wanted {
			if value == candidate {
				return true
			}
		}
	}
	return false
}
