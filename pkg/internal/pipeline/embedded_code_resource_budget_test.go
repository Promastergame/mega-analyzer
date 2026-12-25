package pipeline

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// Override only the central-directory size to exercise the rejection path
// without allocating an oversized ARSC table in the test process.
func resourceBudgetDeclaredSize(t *testing.T, data []byte, name string, size uint32) []byte {
	t.Helper()
	data = bytes.Clone(data)
	eocd := bytes.LastIndex(data, []byte{'P', 'K', 5, 6})
	if eocd < 0 || eocd+22 > len(data) {
		t.Fatal("missing ZIP end record")
	}
	for at := int(binary.LittleEndian.Uint32(data[eocd+16:])); at+46 <= eocd; {
		if !bytes.Equal(data[at:at+4], []byte{'P', 'K', 1, 2}) {
			t.Fatal("invalid test ZIP directory")
		}
		nameLen := int(binary.LittleEndian.Uint16(data[at+28:]))
		extraLen := int(binary.LittleEndian.Uint16(data[at+30:]))
		commentLen := int(binary.LittleEndian.Uint16(data[at+32:]))
		if string(data[at+46:at+46+nameLen]) == name {
			binary.LittleEndian.PutUint32(data[at+24:], size)
			return data
		}
		at += 46 + nameLen + extraLen + commentLen
	}
	t.Fatalf("test ZIP entry %q not found", name)
	return nil
}

func TestEmbeddedAPKResourceSizeCapsPreserveLaterCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		size uint32
	}{
		{"res/values/strings.xml", embeddedAPKStringXMLMaxBytes + 1},
		{"resources.arsc", 64<<20 + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := embeddedTestZIP(t,
				embeddedTestZIPEntry{name: tc.name, data: []byte("oversized optional resource")},
				embeddedTestZIPEntry{name: "classes2.dex", data: embeddedTestDEX()},
			)
			content, err := readEmbeddedAPKAsset(resourceBudgetDeclaredSize(t, data, tc.name, tc.size))
			if err != nil {
				t.Fatalf("optional resource stopped the entire APK scan: %v", err)
			}
			if len(content.dex) != 2 || len(content.manifest) == 0 || len(content.resources) != 0 || len(content.resourceFiles) != 0 {
				t.Fatalf("code coverage or resource caps were lost: %+v", content)
			}
			if len(content.resourceIssues) != 1 || content.resourceIssues[0].Source != tc.name ||
				!strings.Contains(content.resourceIssues[0].Reason, "budget exceeded") || !strings.Contains(content.resourceIssues[0].Reason, "coverage is incomplete") {
				t.Fatalf("resource coverage limit was silent: %+v", content.resourceIssues)
			}
		})
	}
}

func TestEmbeddedAPKResourceCountCapDoesNotSpendExpansionBudget(t *testing.T) {
	const xml = "<resources/>"
	entries := make([]embeddedTestZIPEntry, 0, embeddedAPKStringXMLMaxFiles+2)
	for i := 0; i < embeddedAPKStringXMLMaxFiles; i++ {
		entries = append(entries, embeddedTestZIPEntry{name: fmt.Sprintf("res/values-locale%d/strings.xml", i), data: []byte(xml)})
	}
	const skipped = "res/values-overflow/strings.xml"
	entries = append(entries,
		embeddedTestZIPEntry{name: skipped, data: bytes.Repeat([]byte("x"), 4096)},
		embeddedTestZIPEntry{name: "classes2.dex", data: embeddedTestDEX()},
	)
	// Only the 32 admitted XML files and the code/manifest fit. Inflating even
	// part of the ignored locale file would prevent the final DEX from fitting.
	budget := int64(2*len(embeddedTestDEX()) + len(`<manifest package="safe.test"/>`) + embeddedAPKStringXMLMaxFiles*len(xml))
	data := embeddedTestZIP(t, entries...)
	content, err := readEmbeddedAPKBudget(data, embeddedCodeMaxBytes, budget, 1024)
	if err != nil {
		t.Fatalf("discarded resource XML consumed the later code budget: %v", err)
	}
	if len(content.dex) != 2 || len(content.resourceFiles) != embeddedAPKStringXMLMaxFiles {
		t.Fatalf("resource count cap lost code or admitted excess XML: dex=%d resources=%d", len(content.dex), len(content.resourceFiles))
	}
	if len(content.resourceIssues) != 1 || content.resourceIssues[0].Source != skipped || !strings.Contains(content.resourceIssues[0].Reason, "file count budget exceeded") {
		t.Fatalf("resource file count cap was not reported: %+v", content.resourceIssues)
	}
}

func TestEmbeddedAPKResourceExpansionLimitPreservesLaterCode(t *testing.T) {
	const resource = "resources.arsc"
	data := embeddedTestZIP(t,
		embeddedTestZIPEntry{name: resource, data: bytes.Repeat([]byte("x"), 2*len(embeddedTestDEX()))},
		embeddedTestZIPEntry{name: "classes2.dex", data: embeddedTestDEX()},
	)
	budget := int64(2*len(embeddedTestDEX()) + len(`<manifest package="safe.test"/>`))
	content, err := readEmbeddedAPKBudget(data, embeddedCodeMaxBytes, budget, 1024)
	if err != nil || len(content.dex) != 2 {
		t.Fatalf("optional resource displaced code from the container budget: content=%+v error=%v", content, err)
	}
	if len(content.resourceIssues) != 1 || content.resourceIssues[0].Source != resource || len(content.resources) != 0 {
		t.Fatalf("resource expansion cap was not reported: %+v", content)
	}
}
