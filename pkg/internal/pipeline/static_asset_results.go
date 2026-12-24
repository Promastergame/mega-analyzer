package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func (p *Pipeline) processStaticRecoveredAsset(ctx context.Context, asset staticRecoveredAsset) {
	sourcePath := asset.Name
	if asset.Owner != "" && asset.Owner != "outer" {
		sourcePath = strings.TrimSuffix(asset.Owner, "!/") + "!/" + strings.TrimPrefix(asset.Name, "/")
	}
	artifact := newRecoveredArtifact(asset.Kind, asset.Data, asset.Decryptor, 0, 1, "").artifact
	identity := sha256.Sum256([]byte(artifact.ID + "\x00" + sourcePath + "\x00" + asset.Owner + "\x00" + asset.ParentSHA256))
	artifact.ID = "ra-" + hex.EncodeToString(identity[:8])
	artifact.Status = "classified"
	artifact.SourceLine, artifact.SourceProofKind = asset.Line, "static_asset_decryption"
	artifact.Metadata = map[string]string{"source_path": sourcePath, "source_code": asset.Source,
		"asset_name": asset.Name, "source_container": asset.Owner, "parent_sha256": asset.ParentSHA256,
		"loader": asset.Loader, "algorithm": asset.Proof, "execution": "not executed"}
	if strings.Contains(asset.Proof, "runtime filename selection unverified") {
		artifact.Metadata["selection_limit"] = "Asset candidates match the proved filename pattern; runtime filename selection is unverified."
	}
	summary := p.codeRecoverySummary()
	for _, prior := range summary.Artifacts {
		if prior.SHA256 == artifact.SHA256 && prior.Metadata["source_path"] == sourcePath && prior.Metadata["source_container"] == asset.Owner && prior.Metadata["parent_sha256"] == asset.ParentSHA256 && prior.SourceProofKind == artifact.SourceProofKind {
			return
		}
	}
	path := sourcePath + "!/static-decoded." + asset.Kind
	analysis := &types.FileAnalysis{Path: path, Hash: artifact.SHA256, Size: int64(len(asset.Data)), IsAppCode: true}
	if asset.Kind == "html" || asset.Kind == "json" || asset.Kind == "text" {
		typ := types.FileTypeUnknown
		if asset.Kind == "json" {
			typ = types.FileTypeJSON
		}
		job := FileJob{Path: sourcePath, RelPath: path, Type: typ, ForceAppCode: true, Size: int64(len(asset.Data))}
		if scanned := p.processContent(ctx, job, asset.Data); scanned != nil {
			analysis = scanned
			analysis.Hash = artifact.SHA256
			artifact.Status = "scanned"
		}
		for _, value := range networkrefs.LiteralURLs(string(asset.Data)) {
			analysis.NetworkReferences = append(analysis.NetworkReferences, types.NetworkReference{URL: value,
				Source: "static_asset_decryption: " + sourcePath + " via " + asset.Decryptor, Recovered: true})
		}
	}
	if p.config.OutputDir != "" {
		if dir, err := embeddedOutputDirectory(p.config.OutputDir); err == nil {
			// Keep active markup inert on disk; analysts may inspect it as text.
			suffix := "." + asset.Kind
			if asset.Kind == "html" {
				suffix = ".html.txt"
			}
			output := filepath.Join(dir, artifact.SHA256+suffix)
			if writeEmbeddedCodeFile(output, asset.Data) == nil {
				artifact.Metadata["local_path"] = output
			}
		}
	}
	analysis.RecoveredArtifacts = append(analysis.RecoveredArtifacts, artifact)
	analysis.RecoveredArtifactSummary = &types.RecoveredArtifactSummary{Discovered: 1, Bytes: int64(len(asset.Data)), ByKind: map[string]int{asset.Kind: 1}}
	for i := range analysis.Matches {
		analysis.Matches[i].ResolvedContext = fmt.Sprintf("Static decoded asset %s; %s", sourcePath, asset.Proof)
	}
	summary.Artifacts = append(summary.Artifacts, artifact)
	summary.Bytes += int64(len(asset.Data))
	if asset.Kind == "json" {
		summary.ConfigPayloads++
	}
	if strings.Contains(asset.Kind, "base64") {
		// Ciphertext is retained as inventory, never as a configuration claim.
		analysis.Matches = nil
	}
	p.collectResult(analysis)
}

// Assets belong to the nearest verified APK ancestor, not to whichever sibling
// DEX happened to discover its loader first. Missing/cyclic ancestry stays in
// a distinct unresolved scope instead of borrowing the outer APK's inventory.
func (p *Pipeline) staticAssetContainer(work embeddedCodeWork) (string, string) {
	parent := work.parent
	seen := make(map[string]bool)
	for parent != "" && !seen[parent] {
		seen[parent] = true
		found := false
		if p.result != nil && p.result.CodeRecovery != nil {
			for _, artifact := range p.result.CodeRecovery.Artifacts {
				if artifact.SHA256 != parent {
					continue
				}
				if artifact.Kind == "apk" {
					return "recovered_code/" + parent + ".apk", parent
				}
				parent, found = artifact.Metadata["parent_sha256"], true
				break
			}
		}
		if !found {
			return "recovered_code/" + parent, parent
		}
	}
	if parent != "" {
		return "recovered_code/" + work.parent, work.parent
	}
	return "outer", ""
}
