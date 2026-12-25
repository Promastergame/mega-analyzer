package apkloader

import "strings"

// nativeImportName keeps import matching consistent across the individual
// rules and co-import capabilities. ELF symbol versions and the PE DLL suffix
// identify the binding, not a different API.
func nativeImportName(name string) string {
	if i := strings.IndexByte(name, ':'); i >= 0 {
		name = name[:i]
	}
	if i := strings.IndexByte(name, '@'); i >= 0 {
		name = name[:i]
	}
	return name
}

// scanNativeDescriptorExecution describes an import-set capability only. It
// does not establish that the APIs are called, share buffers/descriptors, or
// execute network data. In particular syscall() does not prove memfd_create,
// and execveat() does not prove AT_EMPTY_PATH without argument recovery.
func scanNativeDescriptorExecution(rep *NativeScanReport, imports map[string]bool) {
	selectNames := func(names ...string) []string {
		var matched []string
		for _, name := range names {
			if imports[name] {
				matched = append(matched, name)
			}
		}
		return matched
	}
	execution := selectNames("fexecve", "execveat")
	receive := selectNames("recv", "recvfrom", "recvmsg", "recvmmsg")
	writes := selectNames("write", "pwrite", "pwrite64", "writev", "pwritev", "pwritev64")
	if len(execution) == 0 || len(receive) == 0 || len(writes) == 0 {
		return
	}

	finding := mkFinding("network-fd-execution-imports", "import", "high",
		"Possible network-fed descriptor execution capability",
		"Network receive, file-descriptor write and execution APIs are co-imported. Their combination can support staging received data for execution, but call sites, shared buffers/descriptors and data flow are not established; this is a capability, not observed behavior or proof of malicious execution.")
	if imports["execveat"] {
		finding.Description += " execveat can also execute a normal path; its flags, including AT_EMPTY_PATH, have not been recovered."
	}
	finding.Evidence = "Co-imports only: execution=[" + strings.Join(execution, ", ") +
		"]; network receive=[" + strings.Join(receive, ", ") +
		"]; descriptor write=[" + strings.Join(writes, ", ") + "]; no call-site or data-flow proof"
	rep.Findings = append(rep.Findings, finding)
}
