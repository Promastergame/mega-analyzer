package axml

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"strings"
	"testing"
)

func characterDataFixture(text string, rawIndex, typedIndex uint32, truncate bool) []byte {
	pool := buildStringPoolChunkWithEntries([]string{"network-security-config", "domain", text})
	start := func(name uint32) []byte {
		b := make([]byte, 36)
		binary.LittleEndian.PutUint16(b[0:2], chunkXMLStartElement)
		binary.LittleEndian.PutUint16(b[2:4], 16)
		binary.LittleEndian.PutUint32(b[4:8], uint32(len(b)))
		binary.LittleEndian.PutUint32(b[12:16], 0xffffffff)
		binary.LittleEndian.PutUint32(b[16:20], 0xffffffff)
		binary.LittleEndian.PutUint32(b[20:24], name)
		binary.LittleEndian.PutUint16(b[24:26], 20)
		binary.LittleEndian.PutUint16(b[26:28], 20)
		return b
	}
	cdata := make([]byte, 28)
	binary.LittleEndian.PutUint16(cdata[0:2], chunkXMLCData)
	binary.LittleEndian.PutUint16(cdata[2:4], 16)
	binary.LittleEndian.PutUint32(cdata[4:8], uint32(len(cdata)))
	binary.LittleEndian.PutUint32(cdata[12:16], 0xffffffff)
	binary.LittleEndian.PutUint32(cdata[16:20], rawIndex)
	binary.LittleEndian.PutUint16(cdata[20:22], 8)
	cdata[23] = typeString
	binary.LittleEndian.PutUint32(cdata[24:28], typedIndex)
	if truncate {
		cdata = cdata[:20]
		binary.LittleEndian.PutUint32(cdata[4:8], uint32(len(cdata)))
	}
	body := bytes.Join([][]byte{pool, start(0), start(1), cdata, buildEndElement(0xffffffff, 1), buildEndElement(0xffffffff, 0)}, nil)
	result := make([]byte, 8)
	binary.LittleEndian.PutUint16(result[0:2], chunkXML)
	binary.LittleEndian.PutUint16(result[2:4], 8)
	binary.LittleEndian.PutUint32(result[4:8], uint32(len(body)+8))
	return append(result, body...)
}

func TestRenderCharacterDataRetainsAndEscapesText(t *testing.T) {
	for _, text := range []string{"47.113.112.162", "api.policy-test.com", `</domain><injected value="x"/>&`} {
		for _, raw := range []uint32{2, 0xffffffff} {
			data := characterDataFixture(text, raw, 2, false)
			rendered, err := Render(data)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Domain string `xml:"domain"`
			}
			if err := xml.Unmarshal([]byte(rendered), &doc); err != nil || strings.TrimSpace(doc.Domain) != text || strings.Contains(rendered, "<injected") {
				t.Fatalf("character data was lost or interpreted as markup: %v\n%s", err, rendered)
			}
		}
	}
}

func TestRenderRejectsMalformedCharacterData(t *testing.T) {
	for _, data := range [][]byte{characterDataFixture("text", 2, 2, true), characterDataFixture("text", 999, 999, false)} {
		if _, err := Render(data); err == nil {
			t.Fatal("malformed character data was silently accepted")
		}
	}
}
