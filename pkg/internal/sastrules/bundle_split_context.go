package sastrules

import (
	"bytes"
	"encoding/xml"
	"io"
	"regexp"
	"strings"
)

var bundleLanguageKey = regexp.MustCompile(`^[a-z]{2,3}(?:-[A-Z][a-z]{3})?(?:[-_](?:[A-Z]{2}|[0-9]{3}))?$`)
var bundleXMLDeclaration = regexp.MustCompile(`^version\s*=\s*(?:"1\.0"|'1\.0')(?:\s+encoding\s*=\s*(?:"[Uu][Tt][Ff]-8"|'[Uu][Tt][Ff]-8'))?(?:\s+standalone\s*=\s*(?:"(?:yes|no)"|'(?:yes|no)'))?\s*$`)

// Play Bundle language maps use "key" for a locale, not a credential. Check
// the complete schema: suppressing just the first entry would hide a later
// password assignment because SAST emits only the first hit per rule/file.
func isPlayBundleSplitMetadata(data []byte) bool {
	if len(data) > 1<<20 {
		return false
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var stack []string
	rootSeen, declarationSeen, entries := false, false, 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return rootSeen && len(stack) == 0 && entries > 0
		}
		if err != nil {
			return false
		}
		switch node := token.(type) {
		case xml.StartElement:
			if node.Name.Space != "" {
				return false
			}
			switch len(stack) {
			case 0:
				if rootSeen || node.Name.Local != "splits" || len(node.Attr) != 0 {
					return false
				}
				rootSeen = true
			case 1:
				if node.Name.Local != "module" || len(node.Attr) != 1 || node.Attr[0].Name != (xml.Name{Local: "name"}) || !bundleSplitIdentifier(node.Attr[0].Value) {
					return false
				}
			case 2:
				if node.Name.Local != "language" || len(node.Attr) != 0 {
					return false
				}
			case 3:
				if node.Name.Local != "entry" || len(node.Attr) != 2 {
					return false
				}
				key, split := "", false
				for _, attr := range node.Attr {
					if attr.Name.Space != "" {
						return false
					}
					switch attr.Name.Local {
					case "key":
						key = attr.Value
					case "split":
						if !bundleSplitIdentifier(attr.Value) {
							return false
						}
						split = true
					default:
						return false
					}
				}
				if !split || len(key) > 35 || !bundleLanguageKey.MatchString(key) {
					return false
				}
				entries++
			default:
				return false
			}
			stack = append(stack, node.Name.Local)
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1] != node.Name.Local {
				return false
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if strings.TrimSpace(string(node)) != "" {
				return false
			}
		case xml.ProcInst:
			if node.Target != "xml" || rootSeen || declarationSeen || !bundleXMLDeclaration.Match(bytes.TrimSpace(node.Inst)) {
				return false
			}
			declarationSeen = true
		default:
			return false
		}
	}
}

func bundleSplitIdentifier(value string) bool {
	if len(value) > 255 {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_' || char == '-' || char == '.') {
			return false
		}
	}
	return true
}
