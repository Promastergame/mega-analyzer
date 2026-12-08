package apkid

import (
	"context"
	"strings"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/filter"
)

var loaderSourceFilter = filter.NewFilter()

// Resolve constructors rather than string-pool descriptors, which also occur
// in imports, documentation and official GMS Dynamite implementations.
func attributeLoaderMatches(ctx context.Context, hits []EvalResult, kind string, data []byte) []EvalResult {
	needed := false
	for _, hit := range hits {
		needed = needed || hit.Rule.Category == CategoryManipulator
	}
	if !needed {
		return hits
	}
	witnesses := map[string]string{}
	scan := func(class, ir string) error {
		if kind == "smali" {
			for _, line := range strings.Split(ir, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), ".class ") {
					parts := strings.Fields(line)
					class = parts[len(parts)-1]
					break
				}
			}
		}
		path := "smali/" + strings.TrimSuffix(strings.TrimPrefix(class, "L"), ";") + ".smali"
		if loaderSourceFilter.ClassifyForPipeline(path).IsLibrary {
			return ctx.Err()
		}
		for _, line := range strings.Split(ir, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "invoke-") || !strings.Contains(line, "-><init>(") {
				continue
			}
			if strings.Contains(line, "Ldalvik/system/DexClassLoader;->") {
				witnesses["manipulator.dex_class_loader"] = class + ": " + line
			}
			if strings.Contains(line, "Ldalvik/system/PathClassLoader;->") || strings.Contains(line, "Ldalvik/system/InMemoryDexClassLoader;->") {
				witnesses["manipulator.path_class_loader"] = class + ": " + line
			}
		}
		return ctx.Err()
	}
	switch kind {
	case "smali":
		_ = scan("", string(data))
	case "dex":
		_ = apkloader.WalkDEXClassIRBytes(ctx, data, scan)
	}
	for i := range hits {
		hit := &hits[i]
		if hit.Rule.Category != CategoryManipulator {
			continue
		}
		if witness := witnesses[hit.Rule.ID]; witness != "" {
			hit.Evidence = witness
		} else {
			hit.ObservationReason = "SDK or unattributed loader reference; no app-owned loader construction confirmed"
		}
	}
	return hits
}
