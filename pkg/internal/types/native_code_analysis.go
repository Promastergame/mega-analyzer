package types

// NativeCodeAnalysis describes a bounded static instruction pass. Unknown
// instructions and missing code metadata make this partial coverage, not a
// whole-program behavioral verdict.
type NativeCodeAnalysis struct {
	Status                  string           `json:"status"`
	Functions               int              `json:"functions"`
	SkippedFunctions        int              `json:"skipped_functions"`
	DecodedInstructions     int              `json:"decoded_instructions"`
	UnknownInstructions     int              `json:"unknown_instructions"`
	ConditionalInstructions int              `json:"conditional_instructions"`
	BytesScanned            int              `json:"bytes_scanned"`
	LimitReached            bool             `json:"limit_reached"`
	Truncated               bool             `json:"truncated"`
	CallSites               []NativeCallSite `json:"call_sites,omitempty"`
	Limitations             []string         `json:"limitations"`
}

// NativeCallSite is an instruction location with an identified direct target
// or syscall ABI. Arguments are constants only when supported instructions
// establish them locally; unknown values are left explicitly unknown.
type NativeCallSite struct {
	Address    uint64           `json:"address"`
	FileOffset uint64           `json:"file_offset"`
	Target     uint64           `json:"target,omitempty"`
	Name       string           `json:"name"`
	ABI        string           `json:"abi,omitempty"`
	Number     *uint64          `json:"syscall_number,omitempty"`
	Arguments  []NativeArgument `json:"arguments,omitempty"`
}

type NativeArgument struct {
	Value uint64 `json:"value,omitempty"`
	Known bool   `json:"known"`
}
