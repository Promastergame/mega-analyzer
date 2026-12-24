package main

import (
	"slices"
	"testing"

	"mega-analyzer/pkg/internal/peinspect"
	"mega-analyzer/pkg/internal/types"
)

func TestMachineCodePENamespaceInventory(t *testing.T) {
	const manifest = "http://schemas.microsoft.com/windows/2003/08/windows-sqm"
	const wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation"
	const overlay = "http://schemas.microsoft.com/office/2006/metadata/properties"
	data := append(make([]byte, 64), []byte(`<a xmlns="`+manifest+`" src="`+manifest+`?value=sample" ref="https://schemas.microsoft.com:8443/windows/sample" other="https://example.com/http://schemas.microsoft.com/windows/sample"/>`)...)
	data = append(data, 0, 0)
	for _, c := range `<b xmlns="` + wpf + `"/>` {
		data = append(data, byte(c), 0)
	}
	pe := &peinspect.Metadata{Sections: []peinspect.SectionView{{Raw: 64, RawSize: uint64(len(data) - 64)}}}
	data = append(data, []byte(overlay+"\x00")...)
	r := types.MachineCodeReport{PE: pe}
	augmentMachineCodeFindings(&r, data, "sample.exe")
	if want := []string{manifest, wpf}; !slices.Equal(r.ContextReferences, want) {
		t.Fatalf("PE namespace references = %q; want %q", r.ContextReferences, want)
	}
}
