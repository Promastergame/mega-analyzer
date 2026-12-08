package finding

import (
	"crypto/sha256"
	"encoding/hex"
)

type Evidence struct {
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
	// Preview is an explicitly bounded display of a longer source string.
	// Snippet and its digest retain the original bytes for machine consumers.
	Preview  string   `json:"preview,omitempty"`
	Digest   string   `json:"sha256"`
	Location Location `json:"location"`
	// Count is the measured number of items summarized by this evidence row.
	Count int `json:"count,omitempty"`
}

func NewEvidence(kind, description, snippet string, location Location) Evidence {
	digest := sha256.Sum256([]byte(snippet))
	return Evidence{
		Type:        kind,
		Description: description,
		Snippet:     snippet,
		Digest:      hex.EncodeToString(digest[:]),
		Location:    location,
	}
}
