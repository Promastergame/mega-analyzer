package rating

import (
	"encoding/json"
	"maps"
	"math"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// ResultProfile returns the score used by every report surface. Serialized
// profiles are supported when existing JSON is rendered again.
func ResultProfile(result *types.AnalysisResult) (RiskProfile, bool) {
	if result == nil {
		return RiskProfile{}, false
	}
	if len(result.Findings) > 0 {
		return ComputeResultProfile(result), true
	}
	switch profile := result.RiskProfile.(type) {
	case RiskProfile:
		profile.Categories = maps.Clone(profile.Categories)
		normalizeSavedCategoryScores(&profile)
		if unresolvedEmbeddedCode(result) {
			applyEvidenceLimits(result, &profile)
		}
		return profile, true
	case *RiskProfile:
		if profile != nil {
			copy := *profile
			copy.Categories = maps.Clone(copy.Categories)
			normalizeSavedCategoryScores(&copy)
			if unresolvedEmbeddedCode(result) {
				applyEvidenceLimits(result, &copy)
			}
			return copy, true
		}
	case map[string]interface{}:
		if _, ok := profile["overall_score"]; ok {
			data, err := json.Marshal(profile)
			var decoded RiskProfile
			if err == nil && json.Unmarshal(data, &decoded) == nil {
				normalizeSavedCategoryScores(&decoded)
				if unresolvedEmbeddedCode(result) {
					applyEvidenceLimits(result, &decoded)
				}
				return decoded, true
			}
		}
	}
	if unresolvedEmbeddedCode(result) {
		return ComputeResultProfile(result), true
	}
	return RiskProfile{}, false
}

func normalizeSavedCategoryScores(profile *RiskProfile) {
	for key, cat := range profile.Categories {
		if cat.Score100 != 0 || cat.Score == 0 {
			continue
		}
		score := cat.ScoreOutOf100()
		// Legacy partial profiles hard-capped all categories at 8/HIGH even
		// when their confirmed critical malware supported an overall 92.
		// Restore that category from its retained count and strongest finding.
		if profile.Inconclusive && profile.OverallScore >= 85 && cat.Score == 8 && cat.MaxScore >= 90 && cat.Count > 0 {
			raw := int(math.Min(10, math.Round(math.Min(10, cat.MaxScore/10)+2.5*math.Log10(float64(cat.Count))))) * 10
			score = min(profile.OverallScore, raw)
		}
		cat.Score100, cat.Score, cat.Level = score, (score+5)/10, LevelForScore(score)
		profile.Categories[key] = cat
	}
}

func unresolvedEmbeddedCode(result *types.AnalysisResult) bool {
	return result != nil && result.CodeRecovery != nil && (result.CodeRecovery.Status == "incomplete" || result.CodeRecovery.UnresolvedSources > 0 || result.CodeRecovery.Budgeted > 0)
}

// ComputeResultProfile scores actionable typed findings. Inventory and
// hardening describe capabilities or protections, not application defects.
// Raw match counts and repeated translations must not increase their risk.
func ComputeResultProfile(result *types.AnalysisResult) RiskProfile {
	var classified []types.ClassifiedFinding
	var malware, vulnerabilities []types.ClassifiedFinding
	if result != nil {
		items := finding.Dedupe(result.Findings)
		for _, item := range items {
			if item.Kind != finding.KindMalware && item.Kind != finding.KindVulnerability {
				continue
			}
			score := findingSeverityScoreForKind(item.Kind, item.Severity)
			if score == 0 {
				continue
			}
			category := types.Category(item.Category)
			if item.Kind == finding.KindMalware && MapCategory(category) == CatSecurity {
				category = types.CategoryMalware
			}
			entry := types.ClassifiedFinding{
				Verdict:    types.VerdictConfirmedAppRisk,
				FinalScore: score,
				Original: &types.Match{
					Categorized:    types.Categorized{Category: category},
					SourceLocation: types.SourceLocation{File: item.Fingerprint},
					Pattern:        item.RuleID,
				},
			}
			classified = append(classified, entry)
			if item.Kind == finding.KindMalware {
				malware = append(malware, entry)
			} else {
				vulnerabilities = append(vulnerabilities, entry)
			}
		}
	}
	profile := ComputeProfile(classified)
	if result != nil {
		applyEvidenceLimits(result, &profile)
		// Apply the same severity, duplicate and partial-coverage rules within each domain.
		domainScore := func(entries []types.ClassifiedFinding) int {
			if len(entries) == 0 {
				return 0
			}
			domain := ComputeProfile(entries)
			applyEvidenceLimits(result, &domain)
			return domain.OverallScore
		}
		profile.Scores = &DomainScores{Vulnerabilities: domainScore(vulnerabilities), Malware: domainScore(malware)}
		// Critical malware evidence cannot corroborate a separate vulnerability.
		if profile.Inconclusive {
			profile.Scores.Vulnerabilities = min(profile.Scores.Vulnerabilities, inconclusiveScoreCap)
		}
		// No scored defect is not a safety verdict while a source-backed
		// behavioral candidate still needs its origin or data use checked.
		if profile.OverallScore == 0 && !profile.Inconclusive && contextualInventory(result) {
			profile.OverallLevel = "REVIEW"
			profile.PrimaryRisk = "Unresolved behavioral context"
		}
	}
	return profile
}

// Vulnerability findings use an exploitability-weighted scale. Manifest
// hygiene issues such as cleartext traffic and an exported receiver are real
// defects, but two MEDIUM platform findings should not look like a HIGH-risk
// application. Malware and high-impact vulnerability severities retain the
// common 0-100 evidence scale.
func findingSeverityScoreForKind(kind finding.Kind, severity string) float64 {
	if kind == finding.KindVulnerability && strings.EqualFold(strings.TrimSpace(severity), "medium") {
		return 10
	}
	return findingSeverityScore(severity)
}

func contextualInventory(result *types.AnalysisResult) bool {
	for _, item := range result.Findings {
		if item.Kind != finding.KindInventory || item.Explanation == nil ||
			(item.Explanation.Status != "needs_context" && item.Explanation.Status != "candidate") {
			continue
		}
		for _, evidence := range item.Evidence {
			if evidence.Location.File != "" && evidence.Location.Line > 0 {
				return true
			}
		}
	}
	return false
}

// inconclusiveScoreCap is the highest score an inconclusive run may report.
// 84 is the top of the HIGH band: incomplete analysis can still say "HIGH
// risk", never an unconditional CRITICAL.
const inconclusiveScoreCap = 84

// inconclusiveScoreCapCritical is the ceiling for inconclusive runs whose
// confirmed findings include a CRITICAL malware verdict. An incomplete
// recovery must not read as "less severe" when the recovered evidence itself
// carries the strongest rating (observed: a double-CRITICAL RAT dropper
// reported 84/100 — the inconclusive cap — while the aggregation engine
// had produced two independent critical verdicts).
const inconclusiveScoreCapCritical = 92

// evidenceCap picks the inconclusive ceiling from the strongest confirmed
// finding: CRITICAL evidence earns the higher cap, everything else stays at
// the conservative default.
func evidenceCap(result *types.AnalysisResult) int {
	if result == nil {
		return inconclusiveScoreCap
	}
	for i := range result.Findings {
		if result.Findings[i].Kind == finding.KindMalware && result.Findings[i].Severity == "critical" {
			return inconclusiveScoreCapCritical
		}
	}
	return inconclusiveScoreCap
}

// applyEvidenceLimits marks incomplete coverage, recovery and data-flow as
// provisional. Hotspot prioritization and an optional licensing/protection
// classifier are not confidence estimates for the retained static findings.
func applyEvidenceLimits(result *types.AnalysisResult, profile *RiskProfile) {
	if profile == nil {
		return
	}
	var reasons []string
	unresolvedCode := unresolvedEmbeddedCode(result)
	if unresolvedCode {
		reasons = append(reasons, "embedded code could not be fully recovered or scanned; the visible shell does not establish application safety")
	}

	df := result.DataFlowStats
	if df.Cancelled {
		reasons = append(reasons, "data-flow analysis was cancelled before coverage was complete")
	}
	switch {
	case df.SliceTimeLimitReached && df.SliceTimeLimitPhase == "indexing":
		reasons = append(reasons, "data-flow time budget expired during indexing, before path tracing began")
	case df.SliceTimeLimitReached && df.SliceTimeLimitPhase == "scheduling":
		reasons = append(reasons, "data-flow time budget expired during scheduling, before path tracing began")
	case df.SlicesTruncated > 0:
		reasons = append(reasons, "data-flow slicing hit its analysis budget; paths were truncated, so the retained evidence is incomplete")
	case df.SliceLimitReached || df.SliceTimeLimitReached || df.LimitReached && !df.Cancelled:
		reasons = append(reasons, "data-flow analysis reached a limit before covering all candidate paths")
	}
	if result.Coverage.LimitReached {
		reasons = append(reasons,
			"file coverage limit reached; parts of the archive were not analyzed")
	}
	if result.Coverage.ParseFailed > 0 || result.Coverage.FilesFailed > 0 ||
		result.Coverage.SkippedBySize > 0 || result.Coverage.SkippedByLimit > 0 {
		reasons = append(reasons,
			"some archive entries were skipped or could not be analyzed")
	}
	if result.Run != nil && result.Run.Status == "incomplete" {
		switch result.Run.StopReason {
		case "gnn_unavailable":
			// Optional protection predictions have their own run diagnostic.
			// Static coverage and recovery limitations are evaluated above.
		case "timeout":
			reasons = append(reasons, "analysis timed out before completing all requested stages")
		case "cancelled":
			reasons = append(reasons, "analysis was cancelled before completing all requested stages")
		case "pipeline_error":
			reasons = append(reasons, "analysis pipeline stopped after an internal error")
		default:
			// More specific data-flow, file-coverage and recovery limits are
			// already reported above. Avoid implying the archive walk stopped.
			if len(reasons) == 0 {
				reasons = append(reasons, "analysis was marked incomplete; inspect the run limitations")
			}
		}
	}
	if len(reasons) == 0 {
		return
	}
	profile.Inconclusive = true
	profile.InconclusiveReason = strings.Join(reasons, "; ")
	if profile.OverallScore == 0 {
		profile.OverallLevel = "UNKNOWN"
	}
	capScore := evidenceCap(result)
	if profile.OverallScore > capScore {
		profile.OverallScore = capScore
		profile.OverallLevel = LevelForScore(profile.OverallScore)
	}
	for key, cat := range profile.Categories {
		// Malware mapped to SECURITY is reassigned to MALWARE above.
		categoryCap := capScore
		if key == CatSecurity {
			categoryCap = inconclusiveScoreCap
		}
		if score := cat.ScoreOutOf100(); score > categoryCap {
			cat.Score100 = categoryCap
			cat.Score = (categoryCap + 5) / 10
			cat.Level = LevelForScore(categoryCap)
			profile.Categories[key] = cat
		}
	}
}

// MeanHotspotConfidence is the report-side hotspot prioritization heuristic
// (mean over hotspots of decision-point confidence, or critical-ratio and
// score blend). It is not calibrated confidence in the application verdict.
func MeanHotspotConfidence(hotspots []types.Hotspot) float64 {
	if len(hotspots) == 0 {
		return 0
	}
	var sum float64
	for _, hs := range hotspots {
		sum += HotspotConfidence(hs)
	}
	return sum / float64(len(hotspots))
}

// HotspotConfidence mirrors the historical report heuristic: decision-point
// confidence when available, otherwise a blend of critical ratio and score.
func HotspotConfidence(hs types.Hotspot) float64 {
	var sum float64
	count := 0
	for _, dp := range hs.DecisionPoints {
		if dp.Confidence > 0 {
			sum += dp.Confidence
			count++
		}
	}
	if count > 0 {
		return clamp01(sum / float64(count))
	}
	if hs.MatchCount > 0 {
		critRatio := float64(hs.CriticalCount) / float64(hs.MatchCount)
		return clamp01(critRatio*0.6 + clamp01(hs.Score/100)*0.4)
	}
	return clamp01(hs.Score / 100)
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// LevelForScore maps a 0-100 score back to its band label.
func LevelForScore(score int) string {
	switch {
	case score >= 85:
		return "CRITICAL"
	case score >= 65:
		return "HIGH"
	case score >= 35:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "SAFE"
	}
}

func findingSeverityScore(value string) float64 {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return 90
	case "high":
		return 70
	case "medium":
		return 40
	case "low":
		return 10
	default:
		return 0
	}
}
