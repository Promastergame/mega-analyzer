package pipeline

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/apkzip"
	"mega-analyzer/pkg/internal/types"
)

// Asset names are not format evidence. Admit executable images only after
// validation, including images stored under a cache/image-style extension.
func embeddedAssetImage(data []byte) (embeddedCodePayload, bool, error) {
	payload := embeddedCodePayload{data: data, algorithm: "asset content signature; executable image independently validated"}
	if unsupportedEmbeddedDEXImage(data) != nil {
		return embeddedCodePayload{}, true, fmt.Errorf("validated embedded DEX version 041 is not supported by the recovery parser")
	}
	switch {
	case bytes.HasPrefix(data, []byte("dex\n")):
		if !validateEmbeddedDEX(data) {
			return embeddedCodePayload{}, true, fmt.Errorf("asset DEX checksum/header validation failed")
		}
		payload.kind = "dex"
	case bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}):
		if !validEmbeddedELF(data) {
			return embeddedCodePayload{}, true, fmt.Errorf("asset ELF header/extent validation failed")
		}
		payload.kind = "elf"
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		if len(data) > embeddedAPKAssetMaxBytes {
			return embeddedCodePayload{}, true, fmt.Errorf("embedded APK byte budget exceeded (cap %d)", embeddedAPKAssetMaxBytes)
		}
		// A regular ZIP (e.g. a document or game resource) is not an APK.
		archive, err := apkzip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil && archive == nil || archive != nil && len(archive.File) > embeddedAPKAssetMaxEntries {
			return embeddedCodePayload{}, false, nil
		}
		manifest, dex := false, false
		for _, entry := range archive.File {
			manifest = manifest || entry.Name == "AndroidManifest.xml"
			dex = dex || strings.HasSuffix(strings.ToLower(entry.Name), ".dex")
		}
		if !manifest || !dex {
			return embeddedCodePayload{}, false, nil
		}
		if _, err := readEmbeddedAPKAsset(data); err != nil {
			return embeddedCodePayload{}, true, err
		}
		payload.kind = "apk"
	default:
		return embeddedCodePayload{}, false, nil
	}
	if payload.kind != "apk" && len(data) > embeddedCodeMaxBytes {
		return embeddedCodePayload{}, true, fmt.Errorf("embedded code image byte budget exceeded (cap %d)", embeddedCodeMaxBytes)
	}
	return payload, true, nil
}

func embeddedCompressedAsset(data []byte, limit int) ([]byte, string, error) {
	if len(data) < 2 || len(data) > embeddedCodeMaxBytes {
		return nil, "", nil
	}
	input := bytes.NewReader(data)
	var reader io.ReadCloser
	var err error
	compression := ""
	switch {
	case data[0] == 0x1f && data[1] == 0x8b:
		compression = "gzip"
		var gz *gzip.Reader
		gz, err = gzip.NewReader(input)
		if err == nil {
			gz.Multistream(false)
			reader = gz
		}
	case data[0]&0x0f == 8 && data[0]>>4 <= 7 && (uint16(data[0])<<8|uint16(data[1]))%31 == 0:
		compression = "zlib"
		reader, err = zlib.NewReader(input)
	default:
		return nil, "", nil
	}
	if err != nil {
		return nil, compression, err
	}
	limit = max(0, min(limit, embeddedCodeMaxBytes))
	body, readErr := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	closeErr := reader.Close()
	if len(body) > limit {
		return body, compression, fmt.Errorf("compressed asset expansion budget exceeded")
	}
	if readErr != nil || closeErr != nil || input.Len() != 0 {
		return body, compression, fmt.Errorf("compressed asset checksum/length validation failed")
	}
	return body, compression, nil
}

func embeddedAssetsContainLoader(data []byte) bool {
	for _, marker := range []string{"Inflater", "Ljavax/crypto/Cipher;", "InMemoryDexClassLoader", "DexClassLoader", "Landroid/util/Base64;", "Ljava/util/Base64;"} {
		if bytes.Contains(data, []byte(marker)) {
			return true
		}
	}
	return false
}

// The existing asset read budget limits total input bytes. A separate expansion
// budget prevents many small compressed resources from multiplying that work.
func discoverEmbeddedAssetCode(assets map[string][]byte) ([]embeddedCodePayload, []types.CodeRecoveryIssue) {
	names := make([]string, 0, len(assets))
	for name := range assets {
		names = append(names, name)
	}
	sort.Strings(names)
	var payloads []embeddedCodePayload
	var issues []types.CodeRecoveryIssue
	expanded := 0
	offsetBudget := &embeddedOffsetBudget{}
	for _, name := range names {
		data := assets[name]
		if ordinaryMediaResource(bytes.NewReader(data), int64(len(data)), mediaExtensionOf(name)) {
			continue
		}
		payload, candidate, err := embeddedAssetImage(data)
		if !candidate && err == nil {
			body, compression, decompressErr := embeddedCompressedAsset(data, (64<<20)-expanded)
			if compression != "" {
				expanded += len(body)
			}
			if len(body) > 0 {
				payload, candidate, err = embeddedAssetImage(body)
				if candidate && decompressErr != nil {
					err = decompressErr
				}
				if candidate && err == nil {
					payload.algorithm = compression + "; checksum/length and executable image validated"
				}
			}
			if compression != "" && strings.Contains(fmt.Sprint(decompressErr), "budget") {
				issues = append(issues, types.CodeRecoveryIssue{Source: name, Reason: "compressed asset expansion budget exceeded"})
				continue
			}
		}
		if !candidate && err == nil {
			images, offsetIssues := discoverAssetOffsetCode(data, name, offsetBudget)
			payloads = append(payloads, images...)
			issues = append(issues, offsetIssues...)
		}
		if candidate && err != nil {
			issues = append(issues, types.CodeRecoveryIssue{Source: name, Reason: err.Error()})
			continue
		}
		if candidate {
			payload.source = name
			payloads = append(payloads, payload)
		}
	}
	sharded, shardIssues := discoverNumberedAssetCode(assets)
	issues = append(issues, shardIssues...)
	for _, payload := range sharded {
		duplicate := false
		for _, prior := range payloads {
			if prior.kind == payload.kind && bytes.Equal(prior.data, payload.data) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			payloads = append(payloads, payload)
		}
	}
	return payloads, issues
}

type numberedAssetPart struct {
	name  string
	index uint64
	data  []byte
}

// discoverNumberedAssetCode joins bounded groups of fully numeric asset names
// in natural numeric order. The joined bytes are admitted only when a standard
// executable container and one of its DEX/ELF images validate independently.
// This recovers sharded JAR/APK payloads without trusting file extensions or
// executing sample code.
func discoverNumberedAssetCode(assets map[string][]byte) ([]embeddedCodePayload, []types.CodeRecoveryIssue) {
	groups := make(map[string][]numberedAssetPart)
	for name, data := range assets {
		base := path.Base(name)
		stem := strings.TrimSuffix(base, path.Ext(base))
		if stem == "" || !isDecimalAssetStem(stem) {
			continue
		}
		index, err := strconv.ParseUint(stem, 10, 64)
		if err != nil {
			continue
		}
		directory := path.Dir(name)
		groups[directory] = append(groups[directory], numberedAssetPart{name: name, index: index, data: data})
	}

	directories := make([]string, 0, len(groups))
	for directory := range groups {
		directories = append(directories, directory)
	}
	sort.Strings(directories)
	var payloads []embeddedCodePayload
	var issues []types.CodeRecoveryIssue
	for _, directory := range directories {
		parts := groups[directory]
		if len(parts) < 2 || len(parts) > 64 {
			continue
		}
		sort.Slice(parts, func(i, j int) bool {
			if parts[i].index == parts[j].index {
				return parts[i].name < parts[j].name
			}
			return parts[i].index < parts[j].index
		})
		// A numbered group may consist of independent complete DEX/APK/ELF
		// files rather than byte shards. They are already admitted one by one;
		// do not concatenate them into a spurious malformed payload.
		if _, candidate, err := embeddedAssetImage(parts[0].data); candidate && err == nil {
			continue
		}
		total := 0
		stems := make([]string, 0, len(parts))
		bounded := true
		for _, part := range parts {
			if len(part.data) == 0 || total > embeddedCodeMaxBytes-len(part.data) {
				bounded = false
				break
			}
			total += len(part.data)
			stems = append(stems, path.Base(part.name))
		}
		if !bounded || total < 4 || !embeddedAssetContainerPrefix(parts[0].data) {
			continue
		}
		joined := make([]byte, 0, total)
		for _, part := range parts {
			joined = append(joined, part.data...)
		}
		source := fmt.Sprintf("%s/[numeric-shards:%s]", directory, strings.Join(stems, ","))
		payload, candidate, err := embeddedAssetImage(joined)
		if err != nil {
			issues = append(issues, types.CodeRecoveryIssue{Source: source, Reason: err.Error()})
			continue
		}
		if candidate {
			payload.source = source
			payload.algorithm = "natural numeric-order shard concatenation; executable image independently validated"
			payload.fragments = summarizeNumberedAssetParts(parts)
			payloads = append(payloads, payload)
			continue
		}
		extracted, archiveIssues := embeddedArchiveCode(joined, source)
		if len(extracted) > 0 {
			fragments := summarizeNumberedAssetParts(parts)
			for i := range extracted {
				extracted[i].fragments = fragments
			}
		}
		payloads = append(payloads, extracted...)
		issues = append(issues, archiveIssues...)
	}
	return payloads, issues
}

func summarizeNumberedAssetParts(parts []numberedAssetPart) []types.RecoveredFragment {
	fragments := make([]types.RecoveredFragment, 0, len(parts))
	offset := 0
	for _, part := range parts {
		size := len(part.data)
		fragments = append(fragments, types.RecoveredFragment{
			Path: part.name, Offset: offset, Size: size,
			PrefixHex: hex.EncodeToString(part.data[:min(size, 12)]), Entropy: shannonEntropy(part.data),
		})
		offset += size
	}
	return fragments
}

func isDecimalAssetStem(stem string) bool {
	for i := 0; i < len(stem); i++ {
		if stem[i] < '0' || stem[i] > '9' {
			return false
		}
	}
	return true
}

func embeddedAssetContainerPrefix(data []byte) bool {
	return bytes.HasPrefix(data, []byte("PK\x03\x04")) ||
		bytes.HasPrefix(data, []byte("dex\n")) ||
		bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'})
}

func embeddedArchiveCode(data []byte, source string) ([]embeddedCodePayload, []types.CodeRecoveryIssue) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(archive.File) > 1024 {
		return nil, nil
	}
	var payloads []embeddedCodePayload
	var issues []types.CodeRecoveryIssue
	expanded := 0
	for _, entry := range archive.File {
		if entry.FileInfo().IsDir() || entry.UncompressedSize64 == 0 ||
			entry.UncompressedSize64 > uint64(embeddedCodeMaxBytes) ||
			entry.UncompressedSize64 > uint64((64<<20)-expanded) {
			continue
		}
		reader, openErr := entry.Open()
		if openErr != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(reader, int64(embeddedCodeMaxBytes)+1))
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil || len(body) > embeddedCodeMaxBytes || uint64(len(body)) != entry.UncompressedSize64 {
			continue
		}
		expanded += len(body)
		payload, candidate, imageErr := embeddedAssetImage(body)
		if imageErr != nil {
			issues = append(issues, types.CodeRecoveryIssue{Source: source + "!/" + entry.Name, Reason: imageErr.Error()})
			continue
		}
		if candidate {
			payload.source = source + "!/" + entry.Name
			payload.algorithm = "natural numeric-order shard concatenation; ZIP entry checksum and executable image independently validated"
			payloads = append(payloads, payload)
		}
	}
	return payloads, issues
}

func (p *Pipeline) discoverEmbeddedAssetWork(assets map[string][]byte, signers [][]byte, parent, prefix string, depth int) []embeddedCodeWork {
	payloads, issues := discoverEmbeddedAssetCode(assets)
	for _, issue := range issues {
		p.recordCodeRecoveryIssue(prefix+issue.Source, issue.Reason, strings.Contains(issue.Reason, "budget"))
	}
	var work []embeddedCodeWork
	for _, payload := range payloads {
		payload.source = prefix + payload.source
		if prefix != "" {
			// Sibling payloads may share fragment measurements.
			payload.fragments = append([]types.RecoveredFragment(nil), payload.fragments...)
			for i := range payload.fragments {
				payload.fragments[i].Path = prefix + payload.fragments[i].Path
			}
		}
		artifact := p.recordEmbeddedCodeArtifact(payload, parent, depth)
		ext := ".dex"
		if payload.kind == "apk" {
			ext = ".apk"
		}
		if payload.kind == "elf" {
			ext = ".so"
		}
		payload.source = "recovered_code/" + artifact.SHA256 + ext
		work = append(work, embeddedCodeWork{payload: payload, parent: parent, depth: depth, scan: true, assets: assets, signers: signers})
	}
	return work
}
