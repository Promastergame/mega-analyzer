package pipeline

import (
	"bytes"
	"encoding/xml"
	"strings"

	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func networkContextSource(path string, class *types.SmaliClass) string {
	if class != nil && class.Name != "" {
		name := strings.TrimSuffix(strings.TrimPrefix(class.Name, "L"), ";")
		return "smali/" + strings.ReplaceAll(name, ".", "/") + ".smali"
	}
	return filter.CanonicalSmaliPath(path)
}

func literalNetworkRole(value, source string) string {
	if role := networkrefs.DocumentationSourceReferenceRole(value, source); role != "" {
		return role
	}
	if role := networkrefs.SDKServiceURLReferenceRole(value, source); role != "" {
		return role
	}
	return networkrefs.ReferenceOnlyNetworkRole(value)
}

// A class with only a normal HTTPS URL can have zero vulnerability matches.
// Keep its parsed literals for network/IOC inventory without raising a risk or
// putting SDK boilerplate back into the finding list.
func hasNetworkInventoryLiterals(file *types.FileAnalysis) bool {
	if file == nil || networkrefs.IsCompressionDictionaryPath(file.Path) {
		return false
	}
	if len(file.NetworkReferences) > 0 {
		return true
	}
	if file.SmaliClass == nil {
		return false
	}
	for _, method := range file.SmaliClass.Methods {
		for _, literal := range method.StringConsts {
			if len(networkrefs.LiteralURLs(literal.Value)) > 0 {
				return true
			}
		}
	}
	for _, field := range file.SmaliClass.Fields {
		if len(networkrefs.LiteralURLs(strings.Trim(field.Value, `"`))) > 0 {
			return true
		}
	}
	return false
}

// Read Android string values rather than scanning XML namespace attributes or
// arbitrary binary data. Retain the resource name and line for IOC evidence.
func retainResourceNetworkReferences(file *types.FileAnalysis, content []byte) {
	path := strings.ToLower(strings.ReplaceAll(file.Path, "\\", "/"))
	if !strings.HasPrefix(path, "res/values") && !strings.Contains(path, "/res/values") {
		return
	}
	decoder := xml.NewDecoder(bytes.NewReader(content))
	for len(file.NetworkReferences) < 256 {
		offset := int(decoder.InputOffset())
		token, err := decoder.Token()
		if err != nil {
			return
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "string" {
			continue
		}
		var name string
		for _, attr := range start.Attr {
			if attr.Name.Local == "name" {
				name = attr.Value
			}
		}
		var value string
		if decoder.DecodeElement(&value, &start) != nil {
			return
		}
		urls := networkrefs.LiteralURLs(value)
		if len(urls) == 0 {
			continue
		}
		// InputOffset precedes whitespace between elements. Find the tag to
		// keep the witness on the declaration rather than the previous line.
		if next := bytes.IndexByte(content[offset:], '<'); next >= 0 {
			offset += next
		}
		line := bytes.Count(content[:offset], []byte{'\n'}) + 1
		for _, value := range urls {
			file.NetworkReferences = append(file.NetworkReferences, types.NetworkReference{URL: value, Line: line, Source: "string/" + name})
			if len(file.NetworkReferences) == 256 {
				break
			}
		}
	}
}
