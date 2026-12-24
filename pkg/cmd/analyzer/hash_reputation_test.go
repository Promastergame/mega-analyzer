package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestLookupVirusTotalHash(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name, want string
		status     int
	}{
		{"known record", "checked", http.StatusOK},
		{"missing hash", "not_found", http.StatusNotFound},
		{"access denied", "unauthorized", http.StatusUnauthorized},
		{"quota", "rate_limited", http.StatusTooManyRequests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/files/"+digest || r.Header.Get("x-apikey") != "test-key" || r.ContentLength != 0 {
					t.Errorf("unexpected lookup request: %s %s, content length %d", r.Method, r.URL.Path, r.ContentLength)
				}
				w.WriteHeader(tc.status)
				if tc.status == http.StatusOK {
					fmt.Fprintf(w, `{"data":{"id":%q,"attributes":{"last_analysis_stats":{"malicious":34,"suspicious":1,"harmless":10,"undetected":20,"timeout":2}}}}`, digest)
				}
			}))
			defer server.Close()
			got := types.HashReputation{SHA256: digest}
			lookupVirusTotalHash(context.Background(), server.Client(), server.URL+"/files/", "test-key", &got)
			if got.Status != tc.want || (tc.status == http.StatusOK && (got.Malicious != 34 || got.Total != 65)) {
				t.Fatalf("unexpected lookup result: %+v", got)
			}
		})
	}
}

func TestCollectHashReputationSkipsRecoveredDexHashesButKeepsAPKContainers(t *testing.T) {
	t.Setenv("MEGA_ANALYZER_VT_API_KEY", "")
	result := types.NewAnalysisResult("")
	result.Run = &types.RunMetadata{ArtifactSHA256: strings.Repeat("a", 64)}
	result.CodeRecovery = &types.CodeRecoverySummary{Artifacts: []types.RecoveredArtifact{
		{Kind: "apk", Status: "verified", SHA256: strings.Repeat("b", 64)},
		{Kind: "dex", Status: "verified", SHA256: strings.Repeat("c", 64)},
	}}

	collectHashReputation(context.Background(), result, "sample.apk")
	if len(result.Run.HashReputation) != 2 {
		t.Fatalf("want outer and nested APK reputation entries only, got %+v", result.Run.HashReputation)
	}
	want := map[string]bool{strings.Repeat("a", 64): true, strings.Repeat("b", 64): true}
	for _, entry := range result.Run.HashReputation {
		if entry.Kind != "APK" || !want[entry.SHA256] {
			t.Fatalf("unexpected reputation entry: %+v", entry)
		}
		delete(want, entry.SHA256)
	}
	if len(want) != 0 {
		t.Fatalf("missing container reputation entries: %v", want)
	}
}

func TestCollectHashReputationKeepsStandaloneDexTarget(t *testing.T) {
	t.Setenv("MEGA_ANALYZER_VT_API_KEY", "")
	digest := strings.Repeat("d", 64)
	result := types.NewAnalysisResult("")
	result.Run = &types.RunMetadata{ArtifactSHA256: digest}
	collectHashReputation(context.Background(), result, "classes.dex")
	if len(result.Run.HashReputation) != 1 || result.Run.HashReputation[0].Kind != "DEX" || result.Run.HashReputation[0].SHA256 != digest {
		t.Fatalf("standalone DEX target hash should remain supported: %+v", result.Run.HashReputation)
	}
}
