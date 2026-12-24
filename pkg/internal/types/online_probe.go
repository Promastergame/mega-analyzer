package types

// OnlineProbeResult is the (opt-in, --online-firebase) live Firebase probe
// outcome. It is kept separate from static findings: every entry was
// obtained from the network at scan time, never from the artifact alone.
// The Google API key is never stored here — only presence and a masked
// preview — so the serialized result is safe to export.
type OnlineProbeResult struct {
	Enabled       bool                      `json:"enabled"`
	Status        string                    `json:"status"` // ok | probe_error | not_configured | skipped
	DatabaseURL   string                    `json:"database_url,omitempty"`
	ProjectNumber string                    `json:"project_number,omitempty"`
	GoogleAppID   string                    `json:"google_app_id,omitempty"`
	PackageName   string                    `json:"package_name,omitempty"`
	APIKeyPresent bool                      `json:"api_key_present,omitempty"`
	APIKeyMasked  string                    `json:"api_key_masked,omitempty"`
	RTDB          *OnlineRTDBResult         `json:"rtdb,omitempty"`
	RemoteConfig  *OnlineRemoteConfigResult `json:"remote_config,omitempty"`
	Findings      []OnlineProbeFinding      `json:"findings,omitempty"`
	IOCs          []string                  `json:"iocs,omitempty"`
	Errors        []string                  `json:"errors,omitempty"`
}

// OnlineRTDBResult classifies the shallow Realtime Database read.
type OnlineRTDBResult struct {
	URL            string   `json:"url,omitempty"`
	StatusCode     int      `json:"status_code"`
	Classification string   `json:"classification"` // public_read | public_empty | auth_required | not_found | probe_error | skipped
	TopLevelKeys   []string `json:"top_level_keys,omitempty"`
	Truncated      bool     `json:"truncated,omitempty"`
}

// OnlineRemoteConfigResult holds the fetched Remote Config template. The
// full entries map is bounded by the probe's 64 KiB read cap; reports show
// only a preview.
type OnlineRemoteConfigResult struct {
	StatusCode      int               `json:"status_code"`
	State           string            `json:"state,omitempty"`
	TemplateVersion string            `json:"template_version,omitempty"`
	TotalEntries    int               `json:"total_entries"`
	Entries         map[string]string `json:"entries,omitempty"`
	Truncated       bool              `json:"truncated,omitempty"`
}

// FirebaseProbeTargets are the extracted Firebase parameters embedded in
// the HTML report so its "Check live (via proxy)" button can POST them to
// the /api/firebase-probe endpoint (Netlify Function on the WASM site, or
// the local analyzer server). Extraction is always offline; the live call
// happens only on button click. APIKey is excluded from JSON exports of
// the analysis result — reports already carry it in matched evidence, and
// the HTML embed reads the field directly.
type FirebaseProbeTargets struct {
	DBURL         string `json:"db_url,omitempty"`
	APIKey        string `json:"-"`
	ProjectNumber string `json:"project_number,omitempty"`
	AppID         string `json:"app_id,omitempty"`
	PackageName   string `json:"package_name,omitempty"`
	CertSHA1      string `json:"cert_sha1,omitempty"`
}

// OnlineProbeFinding is one probe-derived finding. Kind mirrors the static
// finding taxonomy (vulnerability / malware / inventory) so rating buckets
// treat live evidence like static evidence.
type OnlineProbeFinding struct {
	RuleID      string   `json:"rule_id"`
	Kind        string   `json:"kind"` // vulnerability | malware | inventory
	Severity    string   `json:"severity"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Evidence    []string `json:"evidence,omitempty"`
}
