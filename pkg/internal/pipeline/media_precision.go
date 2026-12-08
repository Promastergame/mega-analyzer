package pipeline

import (
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Container signatures and entropy identify content worth inspecting. They
// must not be adapted into malware findings before recovered code or an
// exploit path provides independent evidence of that behavior.
func mediaStructureObservation(path, title, evidence string) types.Match {
	match := newMatchWithScore(types.CategoryMediaAnomaly, path, 1, title, evidence, 2, false)
	match.Severity = types.SeverityInfo
	match.EvidenceType = "file_structure"
	match.Confidence = "high"
	match.Metadata = map[string]string{"finding_kind": string(finding.KindInventory), "title": title}
	match.ReasonForSeverity = "Media/container indicator retained for inspection; format signatures and entropy alone do not establish malware or encrypted content."
	match.Explanation = &finding.Explanation{
		Status: "observation", Summary: match.ReasonForSeverity,
		Limitations: []string{"A file extension, archive structure or payload-like text does not establish code execution or malicious intent."},
		NextChecks:  []string{"Inspect independently validated executable content and its code-level findings in Embedded Code Recovery."},
	}
	return match
}
