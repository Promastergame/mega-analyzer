package main

import (
	"bytes"
	"net/url"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/peinspect"
)

// peNamespaceReferences inventories conventional XML namespaces from mapped
// PE section data, including UTF-16LE resources. This is not a general search
// for endpoints: overlays, certificate bytes and query-bearing URLs are not
// admitted as namespace evidence.
func peNamespaceReferences(data []byte, pe *peinspect.Metadata) []string {
	const maxScannedBytes = 32 << 20
	const maxReferences = 64
	if pe == nil {
		return nil
	}
	budget := uint64(maxScannedBytes)
	var refs []string
	for _, section := range pe.Sections {
		if budget == 0 || len(refs) >= maxReferences {
			break
		}
		if section.Raw == 0 || section.Raw >= uint64(len(data)) || section.RawSize > uint64(len(data))-section.Raw {
			continue
		}
		n := min(section.RawSize, budget)
		budget -= n
		region := data[section.Raw : section.Raw+n]
		for _, prefix := range []string{"http://schemas.microsoft.com", "https://schemas.microsoft.com"} {
			for _, stride := range []int{1, 2} {
				needle := make([]byte, stride*len(prefix))
				for i := range len(prefix) {
					needle[i*stride] = prefix[i]
				}
				for rest := region; len(refs) < maxReferences; {
					i := bytes.Index(rest, needle)
					if i < 0 {
						break
					}
					at := len(region) - len(rest) + i
					candidate := rest[i:]
					rest = candidate[len(needle):]
					if at >= stride && region[at-stride] > ' ' && !strings.ContainsRune(`="'<>(`, rune(region[at-stride])) {
						continue
					}
					if value := peNamespaceLiteral(candidate, stride); value != "" && !slices.Contains(refs, value) {
						refs = append(refs, value)
					}
				}
			}
		}
	}
	slices.Sort(refs)
	return refs
}

func peNamespaceLiteral(data []byte, stride int) string {
	var token [512]byte
	for n, i := 0, 0; n < len(token) && i+stride <= len(data); n, i = n+1, i+stride {
		c := data[i]
		if stride == 2 && data[i+1] != 0 {
			return ""
		}
		if c <= ' ' || strings.ContainsRune(`"'<>)`, rune(c)) {
			value := string(token[:n])
			u, err := url.Parse(value)
			if err == nil && strings.EqualFold(u.Hostname(), "schemas.microsoft.com") && networkrefs.ReferenceOnlyNetworkRole(value) == networkrefs.SDKDocumentationReferenceRole {
				u.Fragment, u.RawFragment = "", ""
				return u.String()
			}
			break
		}
		if c >= 127 || c == '\\' {
			break
		}
		token[n] = c
	}
	return ""
}
