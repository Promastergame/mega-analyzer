package pipeline

import (
	"fmt"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

func pendingIntentTargetSDK(result *types.AnalysisResult) (int, bool) {
	for path, file := range result.Files {
		if file == nil || canonicalArtifactPath(result.TargetDir, path) != "AndroidManifest.xml" {
			continue
		}
		if file.XMLData != nil && file.XMLData.ManifestSource != "" && !file.XMLData.ManifestSourceTruncated {
			_, target, known := androidSDKPolicy([]byte(file.XMLData.ManifestSource))
			return target, known
		}
		for _, match := range file.Matches {
			if match.Category == types.CategoryManifestInfo && match.Context == "Target SDK version" {
				target, err := strconv.Atoi(match.Text)
				return target, err == nil && target > 0
			}
		}
	}
	return 0, false
}

func annotatePendingIntentTarget(match *types.Match, target int, known bool) {
	if match.Category != types.CategoryPendingIntentReview || !known {
		return
	}
	if match.Metadata == nil {
		match.Metadata = map[string]string{}
	}
	match.Metadata["target_sdk"] = strconv.Itoa(target)
	if target >= 31 {
		return
	}
	match.Metadata["explicit_mutability_requirement"] = "not_applicable_for_declared_target"
	note := fmt.Sprintf("The Android 12 explicit-mutability requirement is not applicable to declared target API %d. FLAG_IMMUTABLE is available on runtime API 23+; targetSdk is not a runtime ceiling. No target-SDK compliance defect is reported.", target)
	if !strings.Contains(match.Context, note) {
		match.Context += " " + note
	}
	if match.Explanation != nil {
		match.Explanation.Summary = match.Context
		for _, old := range match.Explanation.Limitations {
			if old == note {
				return
			}
		}
		match.Explanation.Limitations = append(match.Explanation.Limitations, note)
	}
}
