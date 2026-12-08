package pipeline

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// MDX1 is a length-framed sequence, not a DEX header. Validate the complete
// framing before calling it an MDX1 container; a magic match alone is not proof.
func splitMDX1(data []byte, source, algorithm string) ([]embeddedCodePayload, error) {
	if len(data) < 8 || !bytes.Equal(data[:4], []byte("MDX1")) {
		return nil, fmt.Errorf("invalid MDX1 header")
	}
	count := binary.LittleEndian.Uint32(data[4:8])
	if count == 0 || count > embeddedCodeMaxPayloads {
		return nil, fmt.Errorf("MDX1 count exceeds recovery budget or is zero")
	}
	var payloads []embeddedCodePayload
	position := 8
	for i := uint32(0); i < count; i++ {
		if len(data)-position < 4 {
			return nil, fmt.Errorf("truncated MDX1 length")
		}
		size := uint64(binary.LittleEndian.Uint32(data[position : position+4]))
		position += 4
		if size < 112 || size > embeddedCodeMaxBytes || size > uint64(len(data)-position) {
			return nil, fmt.Errorf("invalid MDX1 DEX length")
		}
		image := data[position : position+int(size)]
		if !validateEmbeddedDEX(image) {
			return nil, fmt.Errorf("MDX1 DEX checksum/header validation failed")
		}
		payloads = append(payloads, embeddedCodePayload{kind: "dex", data: image, decrypted: true,
			source:    embeddedOffsetSource(source, position),
			algorithm: fmt.Sprintf("%s; MDX1 block %d/%d at offset 0x%x; length and DEX SHA-1/Adler-32 verified", algorithm, i+1, count, position)})
		position += int(size)
	}
	if position != len(data) {
		return nil, fmt.Errorf("MDX1 trailing bytes or count mismatch")
	}
	joinEmbeddedStaticStage(payloads)
	return payloads, nil
}

// Reuse the bounded executable carver for arbitrary decrypted wrappers. Exact
// DEX extents, table bounds and both checksums are checked independently; magic
// collisions never become payloads. Unsupported 041 images remain explicit
// coverage issues rather than being passed to the 035-040 parser.
func decryptedCodePayloads(data []byte, source, algorithm string) ([]embeddedCodePayload, []types.CodeRecoveryIssue) {
	if len(data) == 0 || len(data) > decryptorMaxAssetBytes {
		return nil, nil
	}
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		if _, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); err != nil {
			return nil, nil
		}
		return []embeddedCodePayload{{kind: "apk", data: data, source: source, algorithm: algorithm, decrypted: true}}, nil
	}
	if bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
		reader, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, nil
		}
		plain, readErr := io.ReadAll(io.LimitReader(reader, decryptorMaxAssetBytes+1))
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil || len(plain) > decryptorMaxAssetBytes || bytes.HasPrefix(plain, []byte{0x1f, 0x8b}) {
			return nil, nil
		}
		return decryptedCodePayloads(plain, source+" (gzip)", algorithm+"; gzip checksum verified")
	}
	var issues []types.CodeRecoveryIssue
	if bytes.HasPrefix(data, []byte("MDX1")) {
		payloads, err := splitMDX1(data, source, algorithm)
		if err == nil {
			return payloads, nil
		}
		issues = append(issues, types.CodeRecoveryIssue{Source: source, Reason: err.Error() + "; independently valid DEX images carved separately"})
	}
	budget := &embeddedOffsetBudget{}
	payloads, carvingIssues := discoverAssetOffsetCode(data, source, budget)
	for i := range payloads {
		payloads[i].decrypted = true
		payloads[i].algorithm = algorithm + "; decrypted-buffer " + payloads[i].algorithm
	}
	return payloads, append(issues, carvingIssues...)
}

func decryptedContainerKind(data []byte) string {
	payloads, issues := decryptedCodePayloads(data, "probe", "static decryption")
	if len(payloads) == 0 && len(issues) == 0 {
		return ""
	}
	if len(payloads) == 0 {
		for _, issue := range issues {
			if strings.Contains(issue.Reason, "validated embedded DEX version 041") {
				return "validated unsupported DEX 041"
			}
		}
		return ""
	}
	if bytes.HasPrefix(data, []byte("MDX1")) {
		if _, err := splitMDX1(data, "probe", "validation"); err == nil {
			return "MDX1"
		}
		return "carved executable container (invalid MDX1 framing)"
	}
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		return "apk"
	}
	if len(payloads) == 1 && bytes.Equal(payloads[0].data, data) {
		return payloads[0].kind
	}
	return "carved executable container"
}
