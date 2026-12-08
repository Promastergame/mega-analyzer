package axml

import (
	"bytes"
	"encoding/xml"
	"io"
	"testing"
)

func TestBinaryAttributeNameCannotInjectXMLMarkup(t *testing.T) {
	data := bytes.Replace(buildMinimalAXML(t), []byte("package"), []byte("\"><x/>\n"), 1)
	m, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if m.InvalidAttributeNames != 1 || bytes.Contains(m.XMLBytes, []byte("<x/>")) {
		t.Fatalf("attribute name became markup: %s", m.XMLBytes)
	}
	d := xml.NewDecoder(bytes.NewReader(m.XMLBytes))
	for {
		_, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decoded XML is malformed: %v\n%s", err, m.XMLBytes)
		}
	}
}
