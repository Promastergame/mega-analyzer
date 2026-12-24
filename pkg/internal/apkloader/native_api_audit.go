package apkloader

import "strings"

// nativeAPIAuditRules ports selected API/CWE/remediation ideas from
// rust/crates/omnisec-scan-native/src/vulns.rs. Its import-only evidence does
// not prove a vulnerable call, attacker-controlled input or security use of
// cryptography. Routine memory, formatted-input, crypto and RNG APIs therefore
// remain inventory; equivalent spellings share one finding and contribution.
// Process execution stays with nativeImportRules and is not scored again.
var nativeAPIAuditRules = []struct {
	id, severity, assessment, cwe, title, detail, remediation string
	symbols                                                   []string
}{
	{
		"gets", "high", "capability", "CWE-120", "Unbounded input API import (gets)",
		"gets provides no destination-size argument and cannot enforce an input bound. Its import warrants review even though an actual reachable call and overflowing input have not been established.",
		"Locate reachable calls and replace gets with fgets using the actual destination capacity; check truncation and input handling.",
		[]string{"gets"},
	},
	{
		"strcpy", "low", "capability", "CWE-120", "Potentially unbounded string-copy API (strcpy)",
		"strcpy has no destination-size argument. Safe use depends on a source-length bound and sufficient destination capacity, neither of which is known from the import.",
		"Review source bounds and destination capacity at each reachable call; use an appropriately bounded copy with explicit termination handling.",
		[]string{"strcpy"},
	},
	{
		"strcat", "low", "capability", "CWE-120", "Potentially unbounded string-append API (strcat)",
		"strcat has no destination-size argument. The remaining capacity and source length are unverified; the import does not demonstrate an overflow.",
		"Review existing destination length, source bounds and remaining capacity; use a bounded append with checked lengths.",
		[]string{"strcat"},
	},
	{
		"sprintf", "low", "capability", "CWE-120", "Potentially unbounded formatting API (sprintf)",
		"sprintf has no destination-size argument. A fixed, bounded format can be safe; the format, arguments and destination capacity have not been recovered.",
		"Review the format and maximum output size at reachable calls; prefer snprintf with the destination capacity and check its return value.",
		[]string{"sprintf"},
	},
	{
		"vsprintf", "low", "capability", "CWE-120", "Potentially unbounded formatting API (vsprintf)",
		"vsprintf has no destination-size argument. The format, variadic arguments and available capacity are unverified, so no overflowing write is established.",
		"Review maximum formatted output size; prefer vsnprintf with the destination capacity and check its return value.",
		[]string{"vsprintf"},
	},
	{
		"formatted-input", "info", "inventory", "CWE-120", "Formatted-input API reference",
		"Formatted-input APIs may use bounded conversions or avoid string conversions entirely. Import names do not reveal the format or any unsafe input bound.",
		"If reachable calls process strings, inspect conversion widths and destination capacities before reporting a weakness.",
		[]string{"scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf", "__isoc99_scanf", "__isoc99_fscanf", "__isoc99_sscanf", "__isoc99_vscanf", "__isoc99_vfscanf", "__isoc99_vsscanf"},
	},
	{
		"alloca", "info", "inventory", "CWE-770", "Stack-allocation API reference",
		"alloca allocates on the stack. The allocation size, repetition and input dependence are unknown; the import does not establish stack exhaustion.",
		"Review allocation sizes and loop behavior; bound stack allocations or use checked heap allocations where appropriate.",
		[]string{"alloca"},
	},
	{
		"temporary-name", "low", "capability", "CWE-377", "Temporary-name API capability",
		"These APIs generate temporary names without atomically creating the file. A race depends on later file-open flags, directory permissions and caller behavior, which have not been established.",
		"Review the later creation step and directory permissions; prefer mkstemp or an equivalent atomic exclusive file creation operation.",
		[]string{"tmpnam", "tmpnam_r", "mktemp", "tempnam"},
	},
	{
		"memory-copy", "info", "inventory", "CWE-120", "Memory-copy API reference",
		"memcpy and memmove are routine memory operations. Source and destination capacities, copy lengths and input provenance are unknown; their presence is not an overflow finding.",
		"Inspect bounds and lengths only at relevant reachable calls; report an overflow only when an invalid access is supported by evidence.",
		[]string{"memcpy", "memmove"},
	},
	{
		"md5", "info", "inventory", "CWE-327", "MD5 API reference",
		"MD5 APIs are available to the binary. They may support checksums or compatibility; no security-sensitive use or reliance on collision resistance is established.",
		"Determine the purpose of reachable uses. For collision-resistant security checks use SHA-256 or a suitable modern hash; assess password hashing separately.",
		[]string{"MD5", "MD5_Init", "MD5_Update", "MD5_Final", "EVP_md5"},
	},
	{
		"sha1", "info", "inventory", "CWE-327", "SHA-1 API reference",
		"SHA-1 APIs are available to the binary. Compatibility and non-security uses exist; the import alone does not establish a vulnerable cryptographic construction.",
		"Determine the construction and security requirement of reachable uses before recommending a migration; replace collision-dependent security uses with a suitable modern hash.",
		[]string{"SHA1", "SHA1_Init", "SHA1_Update", "SHA1_Final", "EVP_sha1"},
	},
	{
		"des", "info", "inventory", "CWE-327", "Legacy DES API reference",
		"DES key-setup or cipher APIs are available. The selected algorithm, actual calls and security context are unverified; a linked compatibility implementation is possible.",
		"Identify reachable cipher operations and compatibility requirements; migrate security-sensitive DES use to an appropriate modern authenticated cipher.",
		[]string{"DES_set_key", "DES_set_key_checked", "DES_set_key_unchecked", "DES_ecb_encrypt", "DES_ncbc_encrypt", "EVP_des_ecb", "EVP_des_cbc"},
	},
	{
		"rc4", "info", "inventory", "CWE-327", "Legacy RC4 API reference",
		"RC4 APIs are available. The import does not establish that RC4 protects data or is used in a reachable security-sensitive path.",
		"Identify the role of reachable RC4 uses; migrate security-sensitive encryption to an appropriate modern authenticated cipher.",
		[]string{"RC4", "RC4_set_key", "EVP_rc4"},
	},
	{
		"noncrypto-rng", "info", "inventory", "CWE-338", "Non-cryptographic random API reference",
		"Non-cryptographic random APIs have routine uses in simulations, sampling and UI behavior. Use for keys, tokens or other security decisions is not established.",
		"Trace reachable uses to determine their purpose; use an operating-system CSPRNG when unpredictable security values are required.",
		[]string{"rand", "srand", "rand_r", "random", "srandom"},
	},
}

// scanNativeAPIAudit only appends findings. The caller owns scoring and the
// pre-existing execution/network rules. Repeated imports, symbol versions and
// repeated enrichment calls cannot add another contribution for the same rule.
func scanNativeAPIAudit(rep *NativeScanReport, imports []string) {
	if rep == nil {
		return
	}
	names := make(map[string]bool, len(imports))
	for _, name := range imports {
		if normalized := nativeImportName(name); normalized != "" {
			names[normalized] = true
		}
	}
	seen := make(map[string]bool, len(rep.Findings))
	for _, finding := range rep.Findings {
		seen[finding.ID] = true
	}
	for _, rule := range nativeAPIAuditRules {
		id := "native-api-" + rule.id
		if seen[id] {
			continue
		}
		var matched []string
		for _, symbol := range rule.symbols {
			if names[symbol] {
				matched = append(matched, symbol)
			}
		}
		if len(matched) == 0 {
			continue
		}
		category := "import"
		if rule.assessment == "inventory" {
			category = "inventory"
		}
		finding := mkFinding(id, category, rule.severity, rule.title,
			rule.detail+" Import presence alone does not establish reachable calls, unsafe arguments, a vulnerability or exploitation. CWE is an audit reference, not a confirmed weakness.")
		finding.Assessment = rule.assessment
		finding.Evidence = "Imported symbols: " + strings.Join(matched, ", ") + "; call sites and arguments are unverified"
		cwe, remediation := rule.cwe, rule.remediation
		finding.CWE, finding.Remediation = &cwe, &remediation
		rep.Findings = append(rep.Findings, finding)
		seen[id] = true
	}
}
