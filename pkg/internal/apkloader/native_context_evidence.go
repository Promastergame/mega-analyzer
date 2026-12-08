package apkloader

import (
	"fmt"
	"strings"

	"mega-analyzer/pkg/internal/finding"
)

// NativeContextEvidence separates source strings from their display windows.
// Offsets describe this exact library copy; ABI grouping happens downstream.
func NativeContextEvidence(refs []NativeContextReference, file string) []finding.Evidence {
	items := make([]finding.Evidence, 0, len(refs))
	for _, ref := range refs {
		desc := fmt.Sprintf("%s full null-terminated string at file offset 0x%x", ref.Section, ref.Offset)
		if !ref.CompleteCString {
			desc = fmt.Sprintf("%s null-terminated printable suffix at file offset 0x%x; starting string boundary unknown", ref.Section, ref.Offset)
		}
		if len(ref.Previews) > 0 {
			desc = fmt.Sprintf("%s reference at file offset 0x%x; bounded preview of adjacent literals; full source block in JSON", ref.Section, ref.Offset)
			if !ref.CompleteCString {
				desc += "; starting string boundary unknown"
			}
		}
		if ref.Kind == "brand_reference" {
			if strings.HasPrefix(ref.Value, "Java_") {
				desc += "; JNI namespace attribution; wallet targeting is not established"
			} else if strings.Contains(ref.Value, ".") {
				desc += "; domain/package reference; verify SNI masking or targeting context"
			}
		}
		item := finding.NewEvidence("native_context_string", desc, ref.Value, finding.Location{File: file})
		var previews []string
		for _, preview := range ref.Previews {
			previews = append(previews, fmt.Sprintf("%s file_offset=0x%x; preview=%q", ref.Section, preview.Offset, preview.Value))
		}
		item.Preview = strings.Join(previews, "\n")
		items = append(items, item)
	}
	return items
}
