package types

import "time"

// RunMetadata describes the core scan without recording command-line secrets,
// tokens, local cache paths or external service credentials.
type RunMetadata struct {
	ID             string            `json:"id,omitempty"`
	ArtifactSHA256 string            `json:"artifact_sha256,omitempty"`
	APKSigning     *APKSigningInfo   `json:"apk_signing,omitempty"`
	APKArchive     *APKArchiveInfo   `json:"apk_archive,omitempty"`
	LureAssets     []AssetDigest     `json:"lure_assets,omitempty"`
	HashReputation []HashReputation  `json:"hash_reputation,omitempty"`
	Identity       map[string]string `json:"identity,omitempty"`
	Status         string            `json:"status"`
	StopReason     string            `json:"stop_reason,omitempty"`
	Limitations    []string          `json:"limitations,omitempty"`
	Profile        string            `json:"profile"`
	TimeoutSeconds int               `json:"timeout_seconds"`
	CoreSettings   map[string]any    `json:"core_settings"`
}

type AssetDigest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   uint64 `json:"size"`
}

type APKArchiveInfo struct {
	MalformedZIP64ExtraEntries    int      `json:"malformed_zip64_extra_entries,omitempty"`
	MalformedZIP64ExtraEntryNames []string `json:"malformed_zip64_extra_entry_names,omitempty"`
	EmptyZIP64Entries             int      `json:"empty_zip64_entries,omitempty"`
	EmptyZIP64EntryNames          []string `json:"empty_zip64_entry_names,omitempty"`
	ShadowedCriticalEntries       int      `json:"shadowed_critical_entries,omitempty"`
	DecoyZIPEntries               []string `json:"decoy_zip_entries,omitempty"`
	Files                         int      `json:"files"`
	ResourceFiles                 int      `json:"resource_files"`
	ShortFlatResources            int      `json:"short_flat_resources"`
	UniformDOSTimestamp           string   `json:"uniform_dos_timestamp,omitempty"`
	ResourceTableDescendants      int      `json:"resource_table_descendants,omitempty"`
	ManifestDescendants           int      `json:"manifest_descendants,omitempty"`
	DEXDescendants                int      `json:"dex_descendants,omitempty"`
	DEXEntries                    int      `json:"dex_entries,omitempty"`
	EmptyDEXEntries               int      `json:"empty_dex_entries,omitempty"`
	LeadingSlashEntries           int      `json:"leading_slash_entries,omitempty"`
	NestedManifestEntries         int      `json:"nested_manifest_entries,omitempty"`
	EncryptedFlagEntries          int      `json:"encrypted_flag_entries,omitempty"`
	ManifestCompressedBytes       uint64   `json:"manifest_compressed_bytes,omitempty"`
	ManifestUncompressedBytes     uint64   `json:"manifest_uncompressed_bytes,omitempty"`
	// AXML chunk-chain validation of the raw compiled manifest. Validated
	// true after the walk ran; an empty anomaly list = clean chain.
	AXMLChunkValidated bool               `json:"axml_chunk_validated,omitempty"`
	AXMLAnomalies      []AXMLChunkAnomaly `json:"axml_anomalies,omitempty"`
}

// AXMLChunkAnomaly is one non-standard chunk in the compiled manifest chain.
type AXMLChunkAnomaly struct {
	Offset     int64  `json:"offset"`
	ChunkType  uint16 `json:"chunk_type"`
	ChunkBytes int64  `json:"chunk_bytes"`
}

type HashReputation struct {
	Kind      string `json:"kind"`
	SHA256    string `json:"sha256"`
	Status    string `json:"status"`
	Malicious int    `json:"malicious,omitempty"`
	Total     int    `json:"total,omitempty"`
}

type APKSigningInfo struct {
	// Source is the APK member path when signing was inspected inside a split archive.
	Source                 string           `json:"source,omitempty"`
	Certificates           []APKCertificate `json:"certificates,omitempty"`
	SigningBlockUnverified bool             `json:"signing_block_unverified,omitempty"`
	Unsigned               bool             `json:"unsigned,omitempty"`
	InspectionIncomplete   bool             `json:"inspection_incomplete,omitempty"`
}

// ManifestSummary is the compact component inventory shown in the report
// header: launcher activity, implementation languages and exported/total
// counts per component kind (the view MobSF puts at the top of its page).
type ManifestSummary struct {
	Package            string   `json:"package,omitempty"`
	MainActivity       string   `json:"main_activity,omitempty"`
	Languages          []string `json:"languages,omitempty"`
	Activities         int      `json:"activities"`
	Services           int      `json:"services"`
	Receivers          int      `json:"receivers"`
	Providers          int      `json:"providers"`
	ExportedActivities int      `json:"exported_activities"`
	ExportedServices   int      `json:"exported_services"`
	ExportedReceivers  int      `json:"exported_receivers"`
	ExportedProviders  int      `json:"exported_providers"`
}

type APKCertificate struct {
	Subject            string    `json:"subject"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	SHA1               string    `json:"sha1"`
	SHA256             string    `json:"sha256"`
	Schemes            []string  `json:"schemes"`
	Verified           bool      `json:"verified"`
	SelfSigned         bool      `json:"self_signed,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm,omitempty"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm,omitempty"`
	KeySizeBits        int       `json:"key_size_bits,omitempty"`
}
