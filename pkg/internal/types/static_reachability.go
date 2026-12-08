package types

type StaticReachability struct {
	PrunedTrivialMethods int                 `json:"pruned_trivial_methods,omitempty"`
	Methods              int                 `json:"methods"`
	Entries              int                 `json:"entries"`
	Reachable            int                 `json:"reachable"`
	SDKLeafMethods       int                 `json:"sdk_leaf_methods,omitempty"`
	UnresolvedCalls      int                 `json:"unresolved_calls"`
	Truncated            bool                `json:"truncated,omitempty"`
	NativeEntries        []string            `json:"native_entries,omitempty"`
	MethodPaths          map[string][]string `json:"method_paths,omitempty"`
	Limitations          string              `json:"limitations"`
}
