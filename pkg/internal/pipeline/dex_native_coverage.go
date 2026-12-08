package pipeline

import (
	"bytes"
	"fmt"
	"path"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const mosaicBridgeDescriptor = "com/android/tools/mosaic/runtime/RuntimeBridge"

func dexMethodDeclarations(ir []byte) (methods, native int) {
	for line := range bytes.Lines(ir) {
		if !bytes.HasPrefix(line, []byte(".method ")) {
			continue
		}
		methods++
		header, _, _ := bytes.Cut(line, []byte("("))
		if bytes.Contains(header, []byte(" native ")) {
			native++
		}
	}
	return methods, native
}

func (p *Pipeline) recordMosaicBridge(path string) {
	for {
		current := p.stats.DEXMosaicBridge.Load()
		if current != nil && *current <= path || p.stats.DEXMosaicBridge.CompareAndSwap(current, &path) {
			return
		}
	}
}

func dexNativeCoverage(result *types.AnalysisResult) *finding.Finding {
	methods, native := result.Coverage.DEXMethods, result.Coverage.DEXNativeMethods
	if native == 0 || methods < native {
		return nil
	}
	bridge := result.Coverage.DEXMosaicBridge
	var libraries []string
	seenLibraries := make(map[string]bool)
	for filePath, file := range result.Files {
		if file == nil || file.Type != types.FileTypeNative {
			continue
		}
		member := canonicalArtifactPath(result.TargetDir, firstNonEmpty(file.Path, filePath))
		if strings.Contains(member, "#code/") || seenLibraries[member] {
			continue
		}
		if name := path.Base(member); name == "libmosaic.so" || name == "libmosaic_runtime.so" {
			seenLibraries[member] = true
			libraries = append(libraries, member)
		}
	}
	description := fmt.Sprintf("%d of %d parsed DEX methods (%.1f%%) are declared native.", native, methods, 100*float64(native)/float64(methods))
	title := "Native method coverage in DEX"
	mosaic := bridge != "" && len(libraries) > 0
	if mosaic {
		title = "Mosaic markers and native method coverage"
		description += " The APK contains the Mosaic RuntimeBridge class and a library with a Mosaic filename."
	}
	location := finding.Location{File: "DEX method declarations"}
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: "android.dex.native_method_coverage", Detector: "dex_native_coverage", Kind: finding.KindInventory,
		Category: string(types.CategoryManifestInfo), Title: title, Description: description,
		Severity: "info", Confidence: 0.99, EvidenceType: "dex_method_declarations", Evidence: description, Location: location,
	})
	item.Evidence[0].Count = native
	if mosaic {
		sort.Strings(libraries)
		bridgeLocation := finding.Location{File: bridge}
		item.Locations = append(item.Locations, bridgeLocation)
		item.Evidence = append(item.Evidence, finding.NewEvidence("dex_class", "Mosaic RuntimeBridge declaration", "com.android.tools.mosaic.runtime.RuntimeBridge", bridgeLocation))
		for _, library := range libraries {
			loc := finding.Location{File: library}
			item.Locations = append(item.Locations, loc)
			item.Evidence = append(item.Evidence, finding.NewEvidence("apk_member", "Mosaic library filename", path.Base(library), loc))
		}
	}
	item.Explanation = &finding.Explanation{Status: "observation", Summary: description,
		Limitations: []string{"The counts cover parsed classes. Native method bodies and individual JNI bindings require analysis of the libraries."}}
	return &item
}
