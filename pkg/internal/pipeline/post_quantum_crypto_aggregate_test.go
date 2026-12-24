package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestAggregatePostQuantumCryptoObservationsCollapsesProviderNoise(t *testing.T) {
	result := &types.AnalysisResult{
		Files: map[string]*types.FileAnalysis{},
		MatchesByCategory: map[types.Category]int{
			types.CategoryCryptoObservation: 109,
		},
	}
	result.Stats.TotalMatches = 109
	paths := []string{"smali/b90.smali", "smali/j30.smali", "smali/l30.smali", "smali/q80.smali", "smali/x80.smali", "smali/y80.smali"}
	for i := 0; i < 109; i++ {
		path := paths[i%len(paths)]
		file := result.Files[path]
		if file == nil {
			file = types.NewFileAnalysis(path, types.FileTypeSmali, 1024)
			result.Files[path] = file
		}
		call := "Lorg/bouncycastle/pqc/crypto/lms/LMSContext;->getParameter()V"
		match := newMatch(types.CategoryCryptoObservation, path, i+1,
			"Post-quantum cryptography API call for HSS / LMS.", call, false)
		match.Severity = types.SeverityInfo
		match.Score = 2
		match.EvidenceType = "smali_ast_dataflow"
		match.MethodName = "run"
		match.ClassName = "b90"
		match.Metadata = map[string]string{
			"rule_id":      "android.crypto.post_quantum.hss_lms",
			"finding_kind": "inventory",
			"title":        "Post-quantum cryptography API reference: HSS / LMS",
			"detector":     "vuln_crypto",
			"pqc_library":  "BouncyCastle PQC",
		}
		file.Matches = append(file.Matches, match)
	}

	if removed := aggregatePostQuantumCryptoObservations(result); removed != 108 {
		t.Fatalf("removed %d duplicate call rows, want 108", removed)
	}
	var summaries []types.Match
	for _, file := range result.Files {
		summaries = append(summaries, file.Matches...)
	}
	if len(summaries) != 1 {
		t.Fatalf("retained %d rows, want one provider/algorithm summary", len(summaries))
	}
	got := summaries[0]
	if got.Metadata["pqc_aggregated"] != "true" || got.Metadata["pqc_reference_count"] != "109" {
		t.Fatalf("missing aggregation metadata: %+v", got.Metadata)
	}
	if !strings.Contains(got.Metadata["title"], "HSS / LMS") || !strings.Contains(got.Metadata["title"], "BouncyCastle PQC") {
		t.Fatalf("summary title does not identify the algorithm and library: %q", got.Metadata["title"])
	}
	if len(got.Evidence) == 0 || len(got.Evidence) > maxPostQuantumReferenceExamples {
		t.Fatalf("expected a bounded sample of evidence, got %d items", len(got.Evidence))
	}
	if finding := typedFindingFromMatch(got, ""); finding.Occurrences != 109 {
		t.Fatalf("typed summary records %d occurrences, want 109", finding.Occurrences)
	}
	if result.Stats.TotalMatches != 1 || result.MatchesByCategory[types.CategoryCryptoObservation] != 1 {
		t.Fatalf("statistics were not reduced with the duplicate rows: total=%d crypto=%d",
			result.Stats.TotalMatches, result.MatchesByCategory[types.CategoryCryptoObservation])
	}
	(&Pipeline{result: result}).buildTypedFindings()
	typedSummaries := 0
	for _, item := range result.Findings {
		if item.RuleID == "android.crypto.post_quantum.hss_lms" {
			typedSummaries++
			if item.Occurrences != 109 {
				t.Fatalf("typed summary reports %d occurrences, want 109", item.Occurrences)
			}
		}
	}
	if typedSummaries != 1 {
		t.Fatalf("typed report contains %d HSS/LMS summaries, want one", typedSummaries)
	}

	if removed := aggregatePostQuantumCryptoObservations(result); removed != 0 {
		t.Fatalf("second pass removed %d rows; aggregation must be idempotent", removed)
	}
	if got.Metadata["pqc_reference_count"] != "109" || result.Stats.TotalMatches != 1 {
		t.Fatalf("second pass changed the aggregate: count=%s total=%d", got.Metadata["pqc_reference_count"], result.Stats.TotalMatches)
	}
}

func TestAggregatePostQuantumCryptoObservationsKeepsProvidersSeparate(t *testing.T) {
	result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{}}
	for i, library := range []string{"BouncyCastle PQC", "JCA provider"} {
		path := []string{"smali/app/BC.smali", "smali/app/Jca.smali"}[i]
		file := types.NewFileAnalysis(path, types.FileTypeSmali, 128)
		match := newMatch(types.CategoryCryptoObservation, path, 5,
			"Post-quantum API reference.", "HSS/LMS", false)
		match.Metadata = map[string]string{
			"rule_id":      "android.crypto.post_quantum.hss_lms",
			"finding_kind": "inventory",
			"detector":     "vuln_crypto",
			"pqc_library":  library,
		}
		file.Matches = []types.Match{match}
		result.Files[path] = file
	}

	if removed := aggregatePostQuantumCryptoObservations(result); removed != 0 {
		t.Fatalf("different providers were incorrectly merged: removed %d rows", removed)
	}
	count := 0
	for _, file := range result.Files {
		count += len(file.Matches)
	}
	if count != 2 {
		t.Fatalf("different providers produced %d summaries, want 2", count)
	}
}
