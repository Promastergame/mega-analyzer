package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestNativeFilterLogGroupsContextInstrumentationAndCorrelation(t *testing.T) {
	var items []types.ClassifiedFinding
	for _, abi := range []string{"arm64-v8a", "armeabi-v7a", "x86", "x86_64"} {
		for _, pattern := range []string{"Native contextual references: proxy tunnel", "frida", "ANTI_ANALYSIS+PAYLOAD"} {
			category := types.CategorySuspiciousNativePayload
			metadata := map[string]string{}
			if strings.HasPrefix(pattern, "Native contextual") {
				category, metadata["rule_id"] = types.CategoryNative, "native.proxy_tunnel"
			}
			items = append(items, types.ClassifiedFinding{Original: &types.Match{Category: category, Pattern: pattern, File: "lib/" + abi + "/liblibpngirr.so", Metadata: metadata},
				Verdict: types.VerdictObservation, SuppressionReason: "Observation"})
		}
	}
	rows := nativeFilterLogRows(items)
	if len(rows) != 3 {
		t.Fatalf("unmerged log: %+v", rows)
	}
	for _, row := range rows {
		if !strings.Contains(row.pattern, " · liblibpngirr.so (arm64-v8a, armeabi-v7a, x86, x86_64)") {
			t.Fatalf("log has no library/ABI context: %+v", row)
		}
	}
	// Separate embedded containers and libraries never collapse together.
	other := *items[0].Original
	other.File = "embedded/one.apk/lib/arm64-v8a/liblibpngirr.so"
	items = append(items, types.ClassifiedFinding{Original: &other, Verdict: types.VerdictObservation, SuppressionReason: "Observation"})
	if len(nativeFilterLogRows(items)) != 4 || strings.Contains(items[0].Original.Pattern, " · ") {
		t.Fatal("container boundary or underlying record changed")
	}
}
