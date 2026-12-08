package types

// AndroidResourceProfile retains bounded resource facts after the decoded
// table is released. Names of generated entries are deliberately not retained
// in the structural profile, so rebuilding with new names remains comparable.
type AndroidResourceProfile struct {
	GeneratedAttributes   int                 `json:"generated_attributes,omitempty"`
	GeneratedRawResources int                 `json:"generated_raw_resources,omitempty"`
	SyncAdapter           bool                `json:"sync_adapter,omitempty"`
	Authenticator         bool                `json:"authenticator,omitempty"`
	Signals               map[string][]string `json:"signals,omitempty"`
}
