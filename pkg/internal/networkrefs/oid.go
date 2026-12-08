package networkrefs

import "mega-analyzer/pkg/internal/addresssyntax"

// IsOIDLiteral recognizes common certificate OID arcs that also have the shape
// of an IPv4 address. This is deliberately not a blanket 1.* or 2.* exclusion.
// Callers must retain explicit URL/host:port evidence for the same value.
func IsOIDLiteral(value string) bool {
	return addresssyntax.IsOIDLiteral(value)
}

// IsOIDReference rejects a quad cut out of a longer dotted number or a known
// certificate OID. Explicit address syntax takes precedence over OID shape.
func IsOIDReference(data []byte, start, end int) bool {
	return addresssyntax.IsOIDReference(data, start, end)
}
