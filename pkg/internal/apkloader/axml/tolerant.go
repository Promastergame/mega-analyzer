package axml

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
)

// DecodeTolerant repairs only the outer size of an otherwise structurally
// complete binary XML document. Chunk bounds, nesting and attribute checks
// remain enforced by Decode; arbitrary bytes are never skipped as XML nodes.
func DecodeTolerant(data []byte) (*Manifest, error) {
	m, err := Decode(data)
	if err == nil && completeManifestXML(m.XMLBytes) {
		return m, nil
	}
	if err == nil {
		err = fmt.Errorf("axml: incomplete manifest document")
	}
	if !IsBinaryXML(data) || len(data) > maxChunkBytes || binary.LittleEndian.Uint32(data[4:8]) == uint32(len(data)) {
		return nil, err
	}
	// A bad outer length must not make a truncated inner chunk acceptable.
	for cursor := uint64(8); cursor < uint64(len(data)); {
		if cursor+8 > uint64(len(data)) {
			return nil, err
		}
		size := uint64(binary.LittleEndian.Uint32(data[cursor+4 : cursor+8]))
		if size < 8 || size > uint64(maxChunkBytes) || cursor+size > uint64(len(data)) {
			return nil, err
		}
		cursor += size
	}
	repaired := bytes.Clone(data)
	binary.LittleEndian.PutUint32(repaired[4:8], uint32(len(repaired)))
	m, repairErr := Decode(repaired)
	if repairErr != nil || !completeManifestXML(m.XMLBytes) {
		return nil, err
	}
	return m, nil
}

func completeManifestXML(data []byte) bool {
	d := xml.NewDecoder(bytes.NewReader(data))
	depth, roots := 0, 0
	for {
		t, err := d.Token()
		if err == io.EOF {
			return roots == 1 && depth == 0
		}
		if err != nil {
			return false
		}
		switch n := t.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
				if n.Name.Local != "manifest" || roots > 1 {
					return false
				}
			}
			depth++
		case xml.EndElement:
			depth--
		}
	}
}
