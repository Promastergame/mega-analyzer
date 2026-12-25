package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"mega-analyzer/pkg/internal/types"
)

func collectHashReputation(ctx context.Context, result *types.AnalysisResult, target string) {
	if result.Run == nil || len(result.Run.HashReputation) != 0 {
		return
	}
	seen := make(map[string]bool)
	add := func(kind, digest string) {
		digest = strings.ToLower(digest)
		if _, err := hex.DecodeString(digest); len(digest) != 64 || err != nil || seen[digest] {
			return
		}
		seen[digest] = true
		result.Run.HashReputation = append(result.Run.HashReputation, types.HashReputation{Kind: kind, SHA256: digest, Status: "not_checked"})
	}
	if len(result.MachineCodeReports) > 0 {
		kind := strings.ToUpper(result.MachineCodeReports[0].Format)
		if kind == "" {
			kind = "BINARY"
		}
		add(kind, result.Run.ArtifactSHA256)
	} else {
		switch strings.ToLower(filepath.Ext(target)) {
		case ".apk":
			add("APK", result.Run.ArtifactSHA256)
		case ".dex":
			add("DEX", result.Run.ArtifactSHA256)
		case ".exe", ".dll", ".sys":
			add("PE", result.Run.ArtifactSHA256)
		case ".so", ".elf":
			add("ELF", result.Run.ArtifactSHA256)
		}
	}
	if result.CodeRecovery != nil {
		for _, artifact := range result.CodeRecovery.Artifacts {
			// Reputation lookups are useful for package/container hashes. The
			// recovered-code table already lists each DEX digest, and querying
			// dozens of classesN.dex entries would crowd the report without
			// improving triage. Keep standalone .dex targets above supported.
			if artifact.Status == "verified" && artifact.Kind == "apk" {
				add("APK", artifact.SHA256)
			}
		}
	}
	token := strings.TrimSpace(os.Getenv("MEGA_ANALYZER_VT_API_KEY"))
	if token == "" || len(result.Run.HashReputation) == 0 || runtime.GOOS == "js" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for i := range result.Run.HashReputation[:min(len(result.Run.HashReputation), 4)] {
		if ctx.Err() != nil {
			break
		}
		entry := &result.Run.HashReputation[i]
		lookupVirusTotalHash(ctx, client, "https://www.virustotal.com/api/v3/files/", token, entry)
		if entry.Status == "rate_limited" || entry.Status == "unauthorized" {
			break
		}
	}
}

func lookupVirusTotalHash(ctx context.Context, client *http.Client, endpoint, token string, entry *types.HashReputation) {
	entry.Status = "unavailable"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+entry.SHA256, nil)
	if err != nil {
		return
	}
	req.Header.Set("x-apikey", token)
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound:
		entry.Status = "not_found"
	case http.StatusUnauthorized, http.StatusForbidden:
		entry.Status = "unauthorized"
	case http.StatusTooManyRequests:
		entry.Status = "rate_limited"
	case http.StatusOK:
		var payload struct {
			Data struct {
				ID         string `json:"id"`
				Attributes struct {
					Stats map[string]int `json:"last_analysis_stats"`
				} `json:"attributes"`
			} `json:"data"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&payload) != nil || !strings.EqualFold(payload.Data.ID, entry.SHA256) {
			return
		}
		stats := payload.Data.Attributes.Stats
		total := stats["malicious"] + stats["suspicious"] + stats["harmless"] + stats["undetected"]
		if total > 0 {
			entry.Status, entry.Malicious, entry.Total = "checked", stats["malicious"], total
		}
	}
}
