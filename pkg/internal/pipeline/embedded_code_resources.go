package pipeline

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/types"
)

const (
	embeddedAPKStringXMLMaxBytes       = 2 << 20
	embeddedAPKStringXMLMaxFiles       = 32
	embeddedAPKResourceStringsMaxBytes = 4 << 20
	embeddedAPKResourceStringsMaxCount = 16384
	embeddedAPKResourceStringMaxValue  = 256 << 10
)

// isEmbeddedStringResourceXML recognizes the resource values exports that
// occasionally remain in packed/recovered APKs. Normal APK builds omit these
// files and keep values in resources.arsc, which is scanned separately.
func isEmbeddedStringResourceXML(name string) bool {
	name = strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "./")
	if strings.ToLower(path.Base(name)) != "strings.xml" {
		return false
	}
	parts := strings.Split(name, "/")
	return len(parts) == 3 && parts[0] == "res" && strings.HasPrefix(strings.ToLower(parts[1]), "values")
}

type embeddedStringXMLValue struct {
	XMLName xml.Name `xml:"string"`
	Name    string   `xml:"name,attr"`
	Value   string   `xml:",chardata"`
}

// embeddedResourceStringsXML decodes bounded string resources into a
// source-readable values XML document. The original ARSC stays in the APK
// inventory; this text view is what endpoint and string detectors consume.
func embeddedResourceStringsXML(data []byte) (*axml.ResourceTable, []byte, error) {
	if len(data) == 0 {
		return nil, nil, nil
	}
	table, err := axml.ParseARSC(data)
	if err != nil {
		return nil, nil, err
	}
	var out bytes.Buffer
	out.WriteString("<resources>\n")
	seen := make(map[string]struct{})
	count := 0
	for _, pkg := range table.Packages {
		for _, typ := range pkg.Types {
			if typ.Name != "string" {
				continue
			}
			for _, entry := range typ.Entries {
				for _, value := range entry.Values {
					if value.RawType != 3 || value.Value == "" || !utf8.ValidString(value.Value) || len(value.Value) > embeddedAPKResourceStringMaxValue {
						continue
					}
					// The same value can be repeated across configurations. A
					// single source occurrence is enough for string/IOC scanning.
					if _, ok := seen[value.Value]; ok {
						continue
					}
					seen[value.Value] = struct{}{}
					if count >= embeddedAPKResourceStringsMaxCount {
						out.WriteString("</resources>\n")
						return table, out.Bytes(), fmt.Errorf("resource string count budget exceeded")
					}
					name := entry.Name
					if name == "" {
						name = fmt.Sprintf("resource_%08x_%d", pkg.ID, entry.ID)
					}
					encoded, marshalErr := xml.Marshal(embeddedStringXMLValue{Name: name, Value: value.Value})
					if marshalErr != nil {
						continue
					}
					if out.Len()+len(encoded)+len("\n</resources>\n") > embeddedAPKResourceStringsMaxBytes {
						out.WriteString("</resources>\n")
						return table, out.Bytes(), fmt.Errorf("resource string byte budget exceeded")
					}
					out.Write(encoded)
					out.WriteByte('\n')
					count++
				}
			}
		}
	}
	out.WriteString("</resources>\n")
	return table, out.Bytes(), nil
}

// scanEmbeddedAPKResources scans real values XML when present and a bounded
// textual export of resources.arsc values. Its virtual paths retain the owner
// APK so stage-2 resources cannot be confused with the outer container.
func (p *Pipeline) scanEmbeddedAPKResources(ctx context.Context, source string, arsc []byte, resourceFiles map[string][]byte) *axml.ResourceTable {
	var table *axml.ResourceTable
	if len(arsc) != 0 {
		var textValues []byte
		var err error
		table, textValues, err = embeddedResourceStringsXML(arsc)
		if err != nil {
			p.recordCodeRecoveryIssue(source+"!/resources.arsc", err.Error(), strings.Contains(err.Error(), "budget"))
		}
		if len(textValues) != 0 {
			p.scanEmbeddedResourceText(ctx, source+"!/resources.arsc/res/values/strings.xml", textValues)
		}
	}
	if len(resourceFiles) == 0 {
		return table
	}
	paths := make([]string, 0, len(resourceFiles))
	for name := range resourceFiles {
		paths = append(paths, name)
	}
	sort.Strings(paths)
	for _, name := range paths {
		if !isEmbeddedStringResourceXML(name) {
			continue
		}
		data := resourceFiles[name]
		if len(data) > 0 && len(data) <= embeddedAPKStringXMLMaxBytes {
			p.scanEmbeddedResourceText(ctx, source+"!/"+name, data)
		}
	}
	return table
}

func (p *Pipeline) scanEmbeddedResourceText(ctx context.Context, source string, data []byte) {
	if p == nil || p.result == nil || len(data) == 0 || ctx.Err() != nil {
		return
	}
	job := FileJob{Path: source, RelPath: source, Type: types.FileTypeXML, Size: int64(len(data)), ForceAppCode: true}
	if analysis := p.processContent(ctx, job, data); analysis != nil {
		p.collectResult(analysis)
	}
}
