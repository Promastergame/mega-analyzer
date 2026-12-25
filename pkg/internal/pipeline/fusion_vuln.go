package pipeline

import (
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
	"mega-analyzer/pkg/ml/fusion"
)

var (
	vulnDetectorsFusionSchema = []string{
		"matches_count_norm",
		"critical_matches_norm",
		"high_matches_norm",
		"crypto_vuln_norm",
		"secret_vuln_norm",
		"network_vuln_norm",
		"manifest_vuln_norm",
		"webview_vuln_norm",
		"ipc_vuln_norm",
		"injection_vuln_norm",
		"hotspots_norm",
		"has_critical_vuln",
	}

	sharedVulnDetectorsIntel *fusion.Intelligence
	vulnDetectorsIntelOnce   sync.Once
	// fusion.Intelligence mutates its online model, feature monitor and
	// similarity memory inside Analyze, none of it internally synchronised.
	// This singleton is reachable from concurrent scan workers, so every
	// entry into Analyze is serialised here.
	vulnDetectorsIntelMu sync.Mutex
)

func getVulnDetectorsIntelligence() *fusion.Intelligence {
	vulnDetectorsIntelOnce.Do(func() {
		cfg := fusion.IntelligenceConfig{
			Schema: vulnDetectorsFusionSchema,
			Fusion: fusion.FusionConfig{
				DisagreementStd: 0.20,
				Threshold:       0.60,
				MinSignals:      2,
			},
			AnomalyWeight:    1.0,
			SimilarityWeight: 0.8,
			OnlineWeight:     1.2,
			OnlineLR:         0.08,
			OnlineL2:         0.001,
		}

		heur := &vulnDetectorsHeuristicScoreProvider{
			schema: vulnDetectorsFusionSchema,
			weight: 1.15,
		}

		sharedVulnDetectorsIntel = fusion.NewIntelligence(cfg, heur)
	})
	return sharedVulnDetectorsIntel
}

type vulnDetectorsHeuristicScoreProvider struct {
	schema []string
	weight float64
}

func (p *vulnDetectorsHeuristicScoreProvider) Name() string    { return "vuln_detectors_heur" }
func (p *vulnDetectorsHeuristicScoreProvider) Weight() float64 { return p.weight }
func (p *vulnDetectorsHeuristicScoreProvider) Score(x []float64) float64 {
	if len(x) < len(p.schema) {
		return 0.0
	}
	// Weighted combination of critical matches, high matches, secrets, network, manifest, webview, and critical flag.
	score := x[1]*0.25 + x[2]*0.15 + x[4]*0.15 + x[5]*0.10 + x[6]*0.10 + x[7]*0.10 + x[11]*0.15
	if score > 1.0 {
		return 1.0
	}
	if score < 0.0 {
		return 0.0
	}
	return score
}

func projectVulnDetectorsFeatures(res *types.AnalysisResult) []float64 {
	return assessVulnFusion(res).features()
}

type vulnFusionAssessment struct {
	total, critical, high, hotspots int
	categories                      map[types.Category]int
}

// assessVulnFusion follows the typed finding contract before the final typed
// export runs. Inventory, hardening and malware have separate interpretations;
// their raw counts must not become vulnerability features or extra evidence.
func assessVulnFusion(res *types.AnalysisResult) vulnFusionAssessment {
	assessment := vulnFusionAssessment{categories: make(map[types.Category]int)}
	if res == nil {
		return assessment
	}
	items := res.Findings
	if len(items) == 0 {
		services := newAndroidServiceContext(res)
		for path, file := range res.Files {
			if file == nil {
				continue
			}
			for _, match := range file.Matches {
				if match.Metadata["synthetic_dataflow"] == "true" {
					continue // emitted by the data-flow converter below
				}
				if match.File == "" {
					match.File = path
				}
				item := typedFindingFromMatch(match, file.Hash)
				if file.SmaliClass != nil {
					services.annotate(&item, file.SmaliClass.Name)
				}
				items = append(items, item)
			}
		}
		for _, match := range res.RuleMatches {
			item := typedFindingFromMatch(match, "")
			class := match.ClassName
			if class == "" {
				class = services.byFile[filepath.Clean(match.File)]
			}
			services.annotate(&item, class)
			items = append(items, item)
		}
		for _, flow := range dedupeDataflows(res.DataFlows) {
			items = append(items, typedFindingFromDataFlow(flow, nil))
		}
		for _, artifact := range res.ArtifactFindings {
			items = append(items, typedFindingFromArtifact(artifact))
		}
	}
	highRiskFiles := make(map[string]bool)
	for _, item := range finding.Dedupe(items) {
		if item.Kind != finding.KindVulnerability {
			continue
		}
		switch item.Severity {
		case "critical", "high", "medium", "low":
		default:
			continue
		}
		assessment.total++
		assessment.categories[types.Category(item.Category)]++
		if item.Severity == "critical" {
			assessment.critical++
		} else if item.Severity == "high" {
			assessment.high++
		}
		if item.Severity == "critical" || item.Severity == "high" {
			for _, location := range item.Locations {
				if location.File != "" {
					highRiskFiles[vulnFusionPath(location.File)] = true
				}
			}
		}
	}
	seenHotspots := make(map[string]bool)
	for _, hotspot := range res.Hotspots {
		path := vulnFusionPath(hotspot.Path)
		if highRiskFiles[path] && !seenHotspots[path] {
			assessment.hotspots++
			seenHotspots[path] = true
		}
	}
	return assessment
}

func vulnFusionPath(path string) string {
	return strings.ReplaceAll(filepath.Clean(path), "\\", "/")
}

func (assessment vulnFusionAssessment) features() []float64 {
	x := make([]float64, len(vulnDetectorsFusionSchema))
	x[0] = clamp01Vuln(float64(assessment.total) / 100.0)
	x[1] = clamp01Vuln(float64(assessment.critical) / 10.0)
	x[2] = clamp01Vuln(float64(assessment.high) / 25.0)
	x[3] = clamp01Vuln(float64(assessment.categories[types.CategoryWeakCrypto]) / 10.0)
	x[4] = clamp01Vuln(float64(assessment.categories[types.CategoryHardcodedSecret]) / 10.0)
	x[5] = clamp01Vuln(float64(assessment.categories[types.CategoryNetwork]+assessment.categories[types.CategoryCleartextTraffic]+assessment.categories[types.CategoryInsecureTLS]) / 15.0)
	x[6] = clamp01Vuln(float64(assessment.categories[types.CategoryExportedComponent]) / 10.0)
	x[7] = clamp01Vuln(float64(assessment.categories[types.CategoryWebViewRemoteJS]) / 10.0)
	x[8] = clamp01Vuln(float64(assessment.categories[types.CategoryPendingIntentVuln]) / 10.0)
	x[9] = clamp01Vuln(float64(assessment.categories[types.CategoryZipSlip]) / 10.0)
	x[10] = clamp01Vuln(float64(assessment.hotspots) / 20.0)
	if assessment.critical > 0 {
		x[11] = 1.0
	}

	return x
}

func clamp01Vuln(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func runVulnDetectorsFusionIntelligence(res *types.AnalysisResult) *fusion.Report {
	if res == nil {
		return nil
	}
	intel := getVulnDetectorsIntelligence()
	assessment := assessVulnFusion(res)
	features := assessment.features()

	var extra []fusion.Evidence
	if assessment.critical > 0 {
		extra = append(extra, fusion.Evidence{
			Factor:       "critical_priority_matches",
			Contribution: 0.35,
			Detail:       fmt.Sprintf("Found %d critical static vulnerability findings; runtime exploitability still requires verification", assessment.critical),
		})
	}
	if count := assessment.categories[types.CategoryHardcodedSecret]; count > 0 {
		extra = append(extra, fusion.Evidence{
			Factor:       "hardcoded_secret_matches",
			Contribution: 0.30,
			Detail:       fmt.Sprintf("Found %d hardcoded-secret findings; credential validity and use require verification", count),
		})
	}
	if assessment.hotspots >= 5 {
		extra = append(extra, fusion.Evidence{
			Factor:       "multiple_hotspots",
			Contribution: 0.25,
			Detail:       fmt.Sprintf("Identified %d hotspots containing high/critical static vulnerability findings", assessment.hotspots),
		})
	}

	sampleID := fmt.Sprintf("vuln_app_%s_findings_%d", res.AppPackage, assessment.total)
	sample := fusion.Sample{
		ID:       sampleID,
		Features: features,
		Extra:    extra,
	}

	vulnDetectorsIntelMu.Lock()
	report, err := intel.Analyze(sample)
	vulnDetectorsIntelMu.Unlock()
	if err != nil {
		return nil
	}

	return &report
}
