package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/types"
)

// Recover inexpensive metadata-directed configuration before DEX processing.
// This pass is independent of graph construction and remains available when a
// bloated DEX consumes the later code-recovery budget.
func (p *Pipeline) recoverMetadataAssets(ctx context.Context, root string) {
	if p.result == nil || p.config == nil || ctx.Err() != nil {
		return
	}
	recovered := apkloader.RecoverMetadataAssetsContext(ctx, root)
	if recovered == nil {
		return
	}
	p.processRecoveredMetadataAssets(ctx, recovered, "")
}

// recoverEmbeddedMetadataAssets applies the same metadata-directed transform
// to an embedded APK's already validated asset entries. Asset names and bytes
// came from readEmbeddedAPKBudget, which checks archive paths, CRCs and limits.
func (p *Pipeline) recoverEmbeddedMetadataAssets(ctx context.Context, prefix string, assets map[string][]byte) {
	if p.result == nil || p.config == nil || ctx.Err() != nil {
		return
	}
	recovered := apkloader.RecoverMetadataAssetsFromMap(assets)
	if recovered == nil {
		return
	}
	p.processRecoveredMetadataAssets(ctx, recovered, prefix)
}

func (p *Pipeline) processRecoveredMetadataAssets(ctx context.Context, recovered *apkloader.MetadataAssetRecovery, prefix string) {
	if recovered == nil {
		return
	}
	p.result.ArtifactFindings = append(p.result.ArtifactFindings, types.ArtifactFinding{
		Path: prefix + recovered.MetadataPath, Severity: types.SeverityInfo,
		Reason: fmt.Sprintf("[ASSET_CONFIG_RECOVERY] Metadata-directed encrypted assets: %d mapped JSON configurations recovered, %d mapped envelopes did not decode to complete JSON, and %d sibling envelopes were unmapped and retained as inventory. Unmapped envelopes are not counted as unresolved code without source-use evidence; encryption alone is not evidence of malware.", len(recovered.Assets), len(recovered.OpaquePaths), len(recovered.UnmappedPaths)),
	})
	for _, issue := range recovered.Issues {
		p.recordCodeRecoveryIssue(prefix+issue.Path, issue.Reason, strings.Contains(issue.Reason, "budget"))
	}
	for _, asset := range recovered.Assets {
		if ctx.Err() != nil {
			p.recordCodeRecoveryIssue(prefix+asset.Path, "configuration scanning canceled", true)
			return
		}
		sourcePath := prefix + asset.Path
		virtualPath := sourcePath + "!/" + asset.LogicalName
		job := FileJob{Path: sourcePath, RelPath: virtualPath, Type: types.FileTypeJSON, Size: int64(len(asset.JSON)), ForceAppCode: true}
		analysis := p.processContent(ctx, job, asset.JSON)
		if analysis == nil {
			p.recordCodeRecoveryIssue(sourcePath, "decoded configuration could not be scanned", false)
			continue
		}
		values, encrypted := metadataConfigStrings(asset.JSON)
		analysis.RecoveredStrings = values
		analysis.NetworkReferences = append(analysis.NetworkReferences, metadataConfigNetworkReferences(asset.JSON)...)
		p.dispatchRecoveredArtifacts(ctx, analysis, job)
		artifact := newRecoveredArtifact("json", asset.JSON, "", 20, 1, "").artifact
		artifact.Status = "scanned"
		artifact.SourceProofKind = "static_metadata_xor"
		artifact.Metadata = map[string]string{
			"source_path": sourcePath, "metadata_path": prefix + recovered.MetadataPath,
			"logical_name": asset.LogicalName, "algorithm": "repeating XOR of hex-decoded key+salt after 20-byte ZM26 header",
			"execution": "not executed",
		}
		if asset.InnerDecoded > 0 {
			artifact.Metadata["algorithm"] += "; DEX-profiled ENC: Base64, adjacent-byte swap and two repeating XOR arrays"
			artifact.Metadata["inner_decoder_source"] = asset.DecoderSource
			artifact.Metadata["inner_decoder_method"] = asset.DecoderMethod
			artifact.Metadata["inner_decoded_values"] = fmt.Sprint(asset.InnerDecoded)
		}
		if p.config.OutputDir != "" {
			if dir, err := embeddedOutputDirectory(p.config.OutputDir); err == nil {
				output := filepath.Join(dir, artifact.SHA256+".json")
				if writeEmbeddedCodeFile(output, asset.JSON) == nil {
					artifact.Metadata["local_path"] = output
				}
			}
		}
		analysis.Hash = artifact.SHA256
		analysis.RecoveredArtifacts = append(analysis.RecoveredArtifacts, artifact)
		for i := range analysis.Matches {
			analysis.Matches[i].ResolvedContext = "metadata-directed decrypted JSON configuration"
		}
		summary := p.codeRecoverySummary()
		summary.Artifacts = append(summary.Artifacts, artifact)
		summary.ConfigPayloads++
		summary.Bytes += int64(len(asset.JSON))
		summary.DecodedStrings += len(values)
		if encrypted > 0 {
			p.recordCodeRecoveryIssue(sourcePath, fmt.Sprintf("decoded JSON still contains %d ENC: values; inner encryption remains unresolved and no endpoint is inferred", encrypted), false)
		}
		p.collectResult(analysis)
	}
}

// Retain the decoded field name with each URL. Flattening JSON into strings
// loses the distinction between a web/help page and a transport endpoint.
// These roles describe configuration intent only, not observed requests.
func metadataConfigNetworkReferences(data []byte) []types.NetworkReference {
	var value any
	if json.Unmarshal(data, &value) != nil {
		return nil
	}
	var out []types.NetworkReference
	var walk func(any, string, string, int)
	walk = func(value any, field, location string, depth int) {
		if depth > 64 || len(out) >= 4096 {
			return
		}
		switch v := value.(type) {
		case string:
			if len(v) > 4096 {
				return
			}
			u, err := url.Parse(v)
			if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ws" && u.Scheme != "wss") {
				return
			}
			role := ""
			switch strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(field)) {
			case "weburl", "helpurl", "supporturl", "privacyurl", "termsurl":
				role = "Web reference from configuration"
			case "serverurl", "socketurl", "websocketurl", "apiurl", "baseurl":
				role = "Configuration endpoint candidate"
			}
			if u.Scheme == "ws" || u.Scheme == "wss" {
				// A WebSocket URL is a transport candidate even when the
				// configuration gives its field an imprecise web/help name.
				role = "Configuration endpoint candidate"
			}
			out = append(out, types.NetworkReference{URL: v, Source: "Decoded JSON field " + location, Role: role, Recovered: true})
		case []any:
			for i, child := range v {
				walk(child, field, fmt.Sprintf("%s[%d]", location, i), depth+1)
			}
		case map[string]any:
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				walk(v[key], key, location+"."+key, depth+1)
			}
		}
	}
	walk(value, "", "$", 0)
	return out
}

// Keep deterministic, bounded JSON string evidence for the existing rule and
// network inventory consumers. The complete JSON already reaches the ordinary
// content detectors; this corpus is an additional representation, not code.
func metadataConfigStrings(data []byte) ([]string, int) {
	var value any
	if json.Unmarshal(data, &value) != nil {
		return nil, 0
	}
	seen := make(map[string]bool)
	var out []string
	bytes, encrypted := 0, 0
	type node struct {
		value any
		depth int
	}
	stack := []node{{value, 0}}
	for len(stack) > 0 {
		item := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if item.depth > 64 {
			continue
		}
		switch v := item.value.(type) {
		case string:
			if strings.HasPrefix(v, "ENC:") {
				encrypted++
			}
			if v != "" && !seen[v] && len(v) <= 4096 && len(out) < 4096 && bytes+len(v) <= 256<<10 {
				seen[v] = true
				out = append(out, v)
				bytes += len(v)
			}
		case []any:
			for i := len(v) - 1; i >= 0; i-- {
				stack = append(stack, node{v[i], item.depth + 1})
			}
		case map[string]any:
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for i := len(keys) - 1; i >= 0; i-- {
				stack = append(stack, node{v[keys[i]], item.depth + 1})
			}
		}
	}
	return out, encrypted
}
