// Package networkrefs distinguishes static metadata from network references.
package networkrefs

import (
	"bytes"
	"strings"
)

// IsXMLMetadataURL excludes namespace identifiers and URLs in XML comments;
// neither is a fetch instruction. Attribute values such as href remain visible.
func IsXMLMetadataURL(content []byte, offset int) bool {
	if IsXMLNamespaceURL(content, offset) {
		return true
	}
	// Resource tables and decoded manifests can expose obfuscated resource
	// names as URL-looking strings (for example
	// <public name="https://example.invalid/15/...">).  The value is a
	// resource identifier, not a transport endpoint.  Keep this check narrow
	// to Android resource elements so an ordinary href/src URL remains visible.
	if IsXMLResourceNameURL(content, offset) || IsXMLResourceReferenceURL(content, offset) {
		return true
	}
	if offset < 0 || offset > len(content) {
		return false
	}
	start := offset - 4096
	if start < 0 {
		start = 0
	}
	before := content[start:offset]
	open := bytes.LastIndex(before, []byte("<!--"))
	return open >= 0 && open > bytes.LastIndex(before, []byte("-->"))
}

// IsXMLResourceNameURL reports URL-looking values used as the `name`
// attribute of an Android resource declaration.  Resource names are normally
// Java identifiers; a URL here is an obfuscation/decoy artifact emitted by
// some resource tables and must not enter the operational IOC inventory.
func IsXMLResourceNameURL(content []byte, offset int) bool {
	if offset <= 0 || offset > len(content) {
		return false
	}
	start := offset - 512
	if start < 0 {
		start = 0
	}
	before := content[start:offset]
	// The URL must be inside an open start tag and immediately follow a
	// name="..."/name='...' attribute.  Restrict the element to resource
	// declarations; manifest component names are handled as application data.
	lt := bytes.LastIndexByte(before, '<')
	gt := bytes.LastIndexByte(before, '>')
	if lt < 0 || lt < gt {
		return false
	}
	tag := bytes.TrimSpace(before[lt+1:])
	if len(tag) == 0 || tag[0] == '/' || tag[0] == '!' || tag[0] == '?' {
		return false
	}
	nameEnd := 0
	for nameEnd < len(tag) && tag[nameEnd] != ' ' && tag[nameEnd] != '\t' && tag[nameEnd] != '\r' && tag[nameEnd] != '\n' && tag[nameEnd] != '>' {
		nameEnd++
	}
	tagName := strings.ToLower(string(tag[:nameEnd]))
	switch tagName {
	case "public", "item", "string", "string-array", "plurals", "style", "attr", "declare-styleable":
	default:
		return false
	}
	quoted := bytes.TrimSpace(before[:len(before)])
	if len(quoted) == 0 || (quoted[len(quoted)-1] != '\'' && quoted[len(quoted)-1] != '"') {
		return false
	}
	quoted = bytes.TrimSpace(quoted[:len(quoted)-1])
	if len(quoted) == 0 || quoted[len(quoted)-1] != '=' {
		return false
	}
	quoted = bytes.TrimSpace(quoted[:len(quoted)-1])
	attrStart := len(quoted)
	for attrStart > 0 && quoted[attrStart-1] != ' ' && quoted[attrStart-1] != '\t' && quoted[attrStart-1] != '\r' && quoted[attrStart-1] != '\n' && quoted[attrStart-1] != '<' {
		attrStart--
	}
	attr := strings.ToLower(string(quoted[attrStart:]))
	return attr == "name" || attr == "type"
}

// IsXMLResourceReferenceURL catches the compact form emitted by manifest
// renderers when a resource reference itself contains a URL-like name, e.g.
// `@https://www.example.invalid/15/...`. Some obfuscated resource names append
// another URL to that same attribute value, so test the value prefix rather
// than requiring @ to precede this particular URL occurrence.
func IsXMLResourceReferenceURL(content []byte, offset int) bool {
	if offset <= 0 || offset > len(content) {
		return false
	}
	start := offset - 512
	if start < 0 {
		start = 0
	}
	before := content[start:offset]
	lt := bytes.LastIndexByte(before, '<')
	gt := bytes.LastIndexByte(before, '>')
	if lt < 0 || lt < gt {
		return false
	}
	tag := before[lt+1:]
	quoteOffset := bytes.LastIndexAny(tag, "'\"")
	if quoteOffset < 0 {
		return false
	}
	assignment := bytes.TrimSpace(tag[:quoteOffset])
	if !bytes.HasSuffix(assignment, []byte("=")) {
		return false
	}
	// A code/string literal containing an ordinary URL remains endpoint
	// evidence; only an XML attribute whose value begins with a URL resource
	// reference is metadata. Check both occurrences in a doubled decoy value.
	valuePrefix := strings.ToLower(strings.TrimSpace(string(tag[quoteOffset+1:])))
	if strings.HasPrefix(valuePrefix, "@https://") || strings.HasPrefix(valuePrefix, "@http://") {
		return true
	}
	// At the first URL occurrence the scan offset follows @, so the scheme is
	// just beyond the inspected prefix. Confirm that it starts a URL here.
	return strings.HasSuffix(valuePrefix, "@") &&
		(bytes.HasPrefix(content[offset:], []byte("https://")) || bytes.HasPrefix(content[offset:], []byte("http://")))
}

// IsXMLNamespaceURL checks the XML attribute containing a URI. The hostname
// alone is insufficient: an image href on the same host can be fetched.
func IsXMLNamespaceURL(content []byte, offset int) bool {
	if offset <= 0 || offset > len(content) {
		return false
	}
	start := offset - 160
	if start < 0 {
		start = 0
	}
	before := bytes.TrimSpace(content[start:offset])
	if len(before) == 0 || (before[len(before)-1] != '"' && before[len(before)-1] != '\'') {
		return false
	}
	before = bytes.TrimSpace(before[:len(before)-1])
	if len(before) == 0 || before[len(before)-1] != '=' {
		return false
	}
	before = bytes.TrimSpace(before[:len(before)-1])
	nameStart := len(before)
	for nameStart > 0 && before[nameStart-1] != ' ' && before[nameStart-1] != '\t' && before[nameStart-1] != '\n' && before[nameStart-1] != '\r' && before[nameStart-1] != '<' {
		nameStart--
	}
	name := strings.ToLower(string(before[nameStart:]))
	return name == "xmlns" || strings.HasPrefix(name, "xmlns:")
}
