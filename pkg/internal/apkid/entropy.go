package apkid

import (
	"fmt"
	"math"
)

// ShannonEntropy computes the Shannon entropy of data in bits per byte
// (range [0.0, 8.0]). Returns 0 for empty input.
//
// Formula: H = -Σ p(x) · log₂(p(x))  over all byte values x in [0,255].
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	n := float64(len(data))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// encryptedAssetEvidence retains the leading entropy sample for opaque assets,
// but measures unclaimed bytes separately for structurally recognized media.
func encryptedAssetEvidence(name string, data []byte) string {
	const minAsset = 50 << 10
	const sampleSize = 64 << 10
	const threshold = 7.8
	if len(data) < minAsset {
		return ""
	}
	end := matchingMediaEnd(name, data)
	if end == 0 {
		if entropy := ShannonEntropy(data[:min(len(data), sampleSize)]); entropy >= threshold {
			return fmt.Sprintf("entropy=%.2f", entropy)
		}
		return ""
	}

	// A separate sample catches an overlay even when the start of the media
	// has low entropy. Use at least 1 KiB for a meaningful 256-bin estimate.
	const minOverlay = 1 << 10
	for offset := end; len(data)-offset >= minOverlay; {
		n := min(len(data)-offset, sampleSize)
		if entropy := ShannonEntropy(data[offset : offset+n]); entropy >= threshold {
			return fmt.Sprintf("entropy=%.2f in trailing bytes (media ends at offset %d)", entropy, end)
		}
		offset += n
	}
	return ""
}
