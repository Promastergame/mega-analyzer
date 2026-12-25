package report

import (
	"fmt"
	"reflect"
	"strings"
	"unicode/utf8"
)

const (
	reportTitleCharacters = 200
	reportNameCharacters  = 180
	reportEvidenceBytes   = 1024
)

// Presentation limits belong at the human report boundary. The copy-on-write
// projection leaves the source result, evidence digests and JSON export intact,
// including when a caller supplies a prebuilt view. It also covers strings used
// in tooltips, data attributes and the report's hidden context data.
func boundedPresentation[T any](input T) T {
	value, changed := boundPresentationValue(reflect.ValueOf(input), "", 0)
	if !changed {
		return input
	}
	return value.Interface().(T)
}

func boundPresentationValue(value reflect.Value, field string, depth int) (reflect.Value, bool) {
	if !value.IsValid() || depth > 64 {
		return value, false
	}
	switch value.Kind() {
	case reflect.String:
		original := value.String()
		bounded := reportDisplayString(original, field)
		if bounded == original {
			return value, false
		}
		out := reflect.New(value.Type()).Elem()
		out.SetString(bounded)
		return out, true
	case reflect.Struct:
		var out reflect.Value
		for i := 0; i < value.NumField(); i++ {
			if !value.Type().Field(i).IsExported() {
				continue
			}
			child, changed := boundPresentationValue(value.Field(i), value.Type().Field(i).Name, depth+1)
			if changed {
				if !out.IsValid() {
					out = reflect.New(value.Type()).Elem()
					out.Set(value)
				}
				out.Field(i).Set(child)
			}
		}
		if out.IsValid() {
			return out, true
		}
	case reflect.Pointer, reflect.Interface:
		if value.IsNil() {
			return value, false
		}
		child, changed := boundPresentationValue(value.Elem(), field, depth+1)
		if changed {
			if value.Kind() == reflect.Interface {
				out := reflect.New(value.Type()).Elem()
				out.Set(child)
				return out, true
			}
			out := reflect.New(value.Type().Elem())
			out.Elem().Set(child)
			return out, true
		}
	case reflect.Slice:
		// Binary assets are not diagnostic text (for example a media preview).
		if value.Type().Elem().Kind() == reflect.Uint8 {
			return value, false
		}
		var out reflect.Value
		for i := 0; i < value.Len(); i++ {
			child, changed := boundPresentationValue(value.Index(i), field, depth+1)
			if changed {
				if !out.IsValid() {
					out = reflect.MakeSlice(value.Type(), value.Len(), value.Len())
					reflect.Copy(out, value)
				}
				out.Index(i).Set(child)
			}
		}
		if out.IsValid() {
			return out, true
		}
	case reflect.Map:
		if value.IsNil() {
			return value, false
		}
		var out reflect.Value
		iter := value.MapRange()
		for iter.Next() {
			child, changed := boundPresentationValue(iter.Value(), field, depth+1)
			if changed {
				if !out.IsValid() {
					out = reflect.MakeMapWithSize(value.Type(), value.Len())
					copyIter := value.MapRange()
					for copyIter.Next() {
						out.SetMapIndex(copyIter.Key(), copyIter.Value())
					}
				}
				out.SetMapIndex(iter.Key(), child)
			}
		}
		if out.IsValid() {
			return out, true
		}
	}
	return value, false
}

func reportDisplayString(value, field string) string {
	// Intentional rendered image assets retain their data URI. They are not
	// finding labels or evidence, and truncating them would corrupt previews.
	key := strings.ToLower(field)
	if strings.HasSuffix(key, "title") {
		return reportTitlePreview(value)
	}
	if key == "name" || key == "names" || strings.HasSuffix(key, "name") ||
		key == "file" || key == "files" || key == "path" || key == "paths" ||
		strings.HasSuffix(key, "path") || key == "target" || key == "source" || key == "sources" || key == "method" || key == "class" {
		return reportNamePreview(value)
	}
	if (key == "datauri" || key == "dataurl") && strings.HasPrefix(value, "data:image/") {
		return value
	}
	return explanationPreview(value)
}

func reportTitlePreview(value string) string {
	value = explanationPreview(compactReportString(value, reportTitleCharacters))
	if strings.HasPrefix(value, "Binary evidence (") {
		return "Binary metadata"
	}
	value = strings.Join(strings.Fields(value), " ")
	return compactReportString(value, reportTitleCharacters)
}

func reportNamePreview(value string) string {
	value = strings.ToValidUTF8(value, "�")
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '�'
		}
		return r
	}, value)
	return compactReportString(value, reportNameCharacters)
}

func compactReportString(value string, limit int) string {
	length := utf8.RuneCountInString(value)
	if length <= limit {
		return value
	}
	marker := fmt.Sprintf(" [len=%d]", length)
	remaining := limit - utf8.RuneCountInString(marker) - 1
	if remaining <= 0 {
		return truncateToRuneBoundary(marker, limit)
	}
	first := (remaining * 2) / 3
	last := remaining - first
	startEnd := 0
	for i := 0; i < first; i++ {
		_, size := utf8.DecodeRuneInString(value[startEnd:])
		startEnd += size
	}
	endStart := len(value)
	for i := 0; i < last; i++ {
		_, size := utf8.DecodeLastRuneInString(value[:endStart])
		endStart -= size
	}
	return value[:startEnd] + "…" + value[endStart:] + marker
}
