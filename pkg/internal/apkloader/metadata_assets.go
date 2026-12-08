package apkloader

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	metadataAssetPath     = "assets/zm26_meta.json"
	metadataAssetMaxBytes = 64 << 10
	metadataAssetMaxFiles = 32
	metadataAssetMaxJSON  = 2 << 20
	metadataAssetBudget   = 8 << 20
)

// MetadataAssetRecovery describes a recognized on-disk asset envelope. It is
// inventory, not a malware verdict: encryption and configuration names alone
// cannot establish a malicious purpose.
type MetadataAssetRecovery struct {
	MetadataPath string
	Assets       []DecodedMetadataAsset
	OpaquePaths  []string
	// UnmappedPaths are sibling envelopes with the same salt that are absent
	// from the metadata map. They remain visible as asset inventory, but do
	// not count as unresolved code/config coverage without a demonstrated use.
	UnmappedPaths []string
	Issues        []MetadataAssetIssue
}

type DecodedMetadataAsset struct {
	Path          string
	LogicalName   string
	JSON          []byte
	InnerDecoded  int
	DecoderSource string
	DecoderMethod string
}

type MetadataAssetIssue struct {
	Path   string
	Reason string
}

// RecoverMetadataAssets recognizes ZM26 envelopes using the key and salt in
// their accompanying metadata. It never executes code or guesses transforms.
// Header/salt matching and complete UTF-8 JSON validation are required before
// plaintext reaches scanners. Root-scoped reads prevent metadata paths and
// symlinks from escaping the input tree; file/count/byte limits bound the work.
func RecoverMetadataAssets(root string) *MetadataAssetRecovery {
	return RecoverMetadataAssetsContext(context.Background(), root)
}

func RecoverMetadataAssetsContext(ctx context.Context, root string) *MetadataAssetRecovery {
	input, err := os.OpenRoot(root)
	if err != nil {
		return nil
	}
	defer input.Close()
	encoded, err := readMetadataAsset(input, metadataAssetPath, metadataAssetMaxBytes)
	if err != nil {
		return nil
	}
	result, salt := recoverMetadataAssetMappings(encoded, func(name string, limit int64) ([]byte, error) {
		return readMetadataAsset(input, name, limit)
	})
	if result == nil {
		return nil
	}
	if metadataAssetsHaveENC(result.Assets) {
		if decoder := discoverMetadataENCDecoder(ctx, input); decoder != nil {
			for i := range result.Assets {
				asset := &result.Assets[i]
				if decoded, count := decodeMetadataENCJSON(asset.JSON, decoder); count > 0 {
					asset.JSON, asset.InnerDecoded = decoded, count
					asset.DecoderSource, asset.DecoderMethod = decoder.source, decoder.method
				}
			}
		}
	}
	// Sibling envelopes with the same salt remain visible even when absent
	// from the mapping. Do not speculate about their content or decrypt them.
	assetsDir, err := input.Open("assets")
	if err != nil {
		return result
	}
	defer assetsDir.Close()
	seen := make(map[string]bool, len(result.Assets)+len(result.OpaquePaths))
	for _, asset := range result.Assets {
		seen[asset.Path] = true
	}
	for _, asset := range result.OpaquePaths {
		seen[asset] = true
	}
	for _, issue := range result.Issues {
		if strings.HasPrefix(issue.Path, "assets/") {
			seen[issue.Path] = true
		}
	}
	for checked := 0; checked < 4096; checked += 128 {
		entries, readErr := assetsDir.ReadDir(128)
		for _, entry := range entries {
			source := "assets/" + entry.Name()
			if entry.IsDir() || !strings.EqualFold(path.Ext(entry.Name()), ".bt") || seen[source] {
				continue
			}
			if len(result.OpaquePaths)+len(result.Assets)+len(result.UnmappedPaths) >= metadataAssetMaxFiles {
				result.Issues = append(result.Issues, MetadataAssetIssue{metadataAssetPath, "sibling envelope count budget exceeded"})
				return result
			}
			f, openErr := input.Open(source)
			if openErr != nil {
				continue
			}
			info, statErr := f.Stat()
			if statErr != nil || !info.Mode().IsRegular() {
				f.Close()
				continue
			}
			var header [12]byte
			_, headerErr := io.ReadFull(f, header[:])
			f.Close()
			if headerErr == nil && bytes.Equal(header[:4], []byte("ZM26")) && bytes.Equal(header[4:], salt) {
				result.UnmappedPaths = append(result.UnmappedPaths, source)
			}
		}
		if readErr != nil {
			sort.Strings(result.OpaquePaths)
			sort.Strings(result.UnmappedPaths)
			return result
		}
	}
	result.Issues = append(result.Issues, MetadataAssetIssue{metadataAssetPath, "sibling envelope directory inventory budget exceeded"})
	sort.Strings(result.OpaquePaths)
	sort.Strings(result.UnmappedPaths)
	return result
}

// RecoverMetadataAssetsFromMap recovers mapped configuration files from an
// already validated embedded APK asset map. The archive parser has already
// bounded and CRC-checked these entry bytes; decoding still requires the
// declared mapping, ZM26 header, matching salt and complete JSON validation.
// It deliberately does not guess any inner ENC transformation.
func RecoverMetadataAssetsFromMap(entries map[string][]byte) *MetadataAssetRecovery {
	encoded, ok := entries[metadataAssetPath]
	if !ok || len(encoded) > metadataAssetMaxBytes {
		return nil
	}
	result, salt := recoverMetadataAssetMappings(encoded, func(name string, limit int64) ([]byte, error) {
		data, ok := entries[name]
		if !ok || int64(len(data)) > limit || limit <= 0 {
			return nil, fmt.Errorf("asset unavailable or exceeds byte budget")
		}
		return data, nil
	})
	if result == nil {
		return nil
	}
	seen := make(map[string]bool, len(result.Assets)+len(result.OpaquePaths))
	for _, asset := range result.Assets {
		seen[asset.Path] = true
	}
	for _, asset := range result.OpaquePaths {
		seen[asset] = true
	}
	for _, issue := range result.Issues {
		if strings.HasPrefix(issue.Path, "assets/") {
			seen[issue.Path] = true
		}
	}
	for name, data := range entries {
		if !strings.HasPrefix(name, "assets/") || !strings.EqualFold(path.Ext(name), ".bt") || seen[name] || len(result.Assets)+len(result.OpaquePaths)+len(result.UnmappedPaths) >= metadataAssetMaxFiles || len(data) < 12 {
			continue
		}
		if bytes.Equal(data[:4], []byte("ZM26")) && bytes.Equal(data[4:12], salt) {
			result.UnmappedPaths = append(result.UnmappedPaths, name)
		}
	}
	if len(result.Assets)+len(result.OpaquePaths)+len(result.UnmappedPaths) >= metadataAssetMaxFiles {
		result.Issues = append(result.Issues, MetadataAssetIssue{metadataAssetPath, "sibling envelope count budget exceeded"})
	}
	sort.Strings(result.OpaquePaths)
	sort.Strings(result.UnmappedPaths)
	return result
}

func recoverMetadataAssetMappings(encoded []byte, read func(string, int64) ([]byte, error)) (*MetadataAssetRecovery, []byte) {
	var meta struct {
		XORKey  string            `json:"xor_key"`
		Salt    string            `json:"salt"`
		Mapping map[string]string `json:"mapping"`
	}
	if json.Unmarshal(encoded, &meta) != nil || len(meta.Mapping) == 0 ||
		len(meta.XORKey) < 16 || len(meta.XORKey) > 128 || len(meta.Salt) != 16 {
		return nil, nil
	}
	key, err := hex.DecodeString(meta.XORKey + meta.Salt)
	if err != nil {
		return nil, nil
	}
	salt, _ := hex.DecodeString(meta.Salt)
	result := &MetadataAssetRecovery{MetadataPath: metadataAssetPath}
	if len(meta.Mapping) > metadataAssetMaxFiles {
		result.Issues = append(result.Issues, MetadataAssetIssue{metadataAssetPath, "configuration mapping exceeds asset count budget"})
		return result, salt
	}
	logicalNames := make([]string, 0, len(meta.Mapping))
	for name := range meta.Mapping {
		logicalNames = append(logicalNames, name)
	}
	sort.Strings(logicalNames)
	seen := make(map[string]bool)
	remaining := metadataAssetBudget
	for _, name := range logicalNames {
		asset := meta.Mapping[name]
		// Only data files participate. The logical name is provenance and is
		// never used as an output filesystem path.
		if !validMetadataAssetName(name) || !strings.EqualFold(path.Ext(name), ".json") || !validMetadataAssetName(asset) {
			result.Issues = append(result.Issues, MetadataAssetIssue{metadataAssetPath, "configuration mapping contains an invalid relative JSON or asset path"})
			continue
		}
		source := "assets/" + asset
		if seen[source] {
			continue
		}
		seen[source] = true
		limit := metadataAssetMaxJSON
		if remaining < limit {
			limit = remaining
		}
		data, readErr := read(source, int64(limit))
		if readErr != nil {
			result.Issues = append(result.Issues, MetadataAssetIssue{source, "mapped configuration unavailable or exceeds byte budget"})
			continue
		}
		remaining -= len(data)
		if len(data) <= 20 || !bytes.Equal(data[:4], []byte("ZM26")) || !bytes.Equal(data[4:12], salt) {
			result.Issues = append(result.Issues, MetadataAssetIssue{source, "mapped configuration does not match the metadata envelope header and salt"})
			continue
		}
		decoded := make([]byte, len(data)-20)
		for i, value := range data[20:] {
			decoded[i] = value ^ key[i%len(key)]
		}
		trimmed := bytes.TrimSpace(decoded)
		if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') || !utf8.Valid(decoded) || !json.Valid(decoded) {
			result.OpaquePaths = append(result.OpaquePaths, source)
			result.Issues = append(result.Issues, MetadataAssetIssue{source, "recognized encrypted envelope; metadata XOR did not recover a complete JSON object or array"})
			continue
		}
		result.Assets = append(result.Assets, DecodedMetadataAsset{Path: source, LogicalName: name, JSON: decoded})
	}
	sort.Strings(result.OpaquePaths)
	return result, salt
}

func validMetadataAssetName(name string) bool {
	return len(name) <= 512 && fs.ValidPath(name) && name != "." && !strings.ContainsAny(name, "\\:\x00")
}

func readMetadataAsset(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit || limit <= 0 {
		return nil, fmt.Errorf("asset is not a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, fmt.Errorf("asset read budget exceeded")
	}
	return data, nil
}
