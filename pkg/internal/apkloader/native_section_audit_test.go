package apkloader

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/elf"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func nativeAuditAlphabet(size int) []byte {
	body := make([]byte, size)
	for i := range body {
		body[i] = byte(i)
	}
	return body
}

func nativeAuditELF(t *testing.T, body []byte) ([]byte, *elf.File) {
	t.Helper()
	data := nativeELFFixture(nil, body)
	shoff := binary.LittleEndian.Uint64(data[40:])
	binary.LittleEndian.PutUint64(data[shoff+2*64+8:], uint64(elf.SHF_ALLOC))
	binary.LittleEndian.PutUint64(data[shoff+2*64+16:], 0x400100)
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return data, f
}

func nativeAuditFindings(report *NativeScanReport, id string) []NativeFinding {
	var out []NativeFinding
	for _, finding := range report.Findings {
		if finding.ID == id {
			out = append(out, finding)
		}
	}
	return out
}

func TestNativeELFSectionAuditLocalizesEntropyWithoutRisk(t *testing.T) {
	body := make([]byte, 128<<10)
	copy(body[32<<10:], nativeAuditAlphabet(8192))
	if shannonEntropy(body) >= 7 {
		t.Fatal("fixture no longer represents a low-entropy container")
	}
	data, f := nativeAuditELF(t, body)
	before := append([]byte(nil), data...)
	report := &NativeScanReport{}
	scanNativeELFSections(report, f, data)
	measurements := nativeAuditFindings(report, "elf-section-entropy-measurement")
	if len(measurements) != 1 || measurements[0].FileOffset == nil || *measurements[0].FileOffset != 256+32<<10 {
		t.Fatalf("localized region lost or overlapping windows duplicated: %+v", measurements)
	}
	if !strings.Contains(measurements[0].Evidence, "region_bytes=8192") || !strings.Contains(measurements[0].Evidence, "audited_section_entropy=") {
		t.Fatalf("measurement lacks section/window statistics: %+v", measurements[0])
	}
	finalizeNativeReport(report)
	if report.Score != 0 || report.Verdict != "no-risk-indicators" || measurements[0].Assessment != "inventory" || measurements[0].Severity != "info" || strings.Contains(strings.ToLower(measurements[0].Title), "packed") {
		t.Fatalf("entropy measurement implied packing/malware: %+v", report)
	}
	if !bytes.Equal(before, data) {
		t.Fatal("section audit modified source bytes")
	}
}

func TestNativeELFSectionAuditWindowsAndOutputAreBounded(t *testing.T) {
	regions, limited := nativeSectionEntropyRegions(nativeAuditAlphabet(5000), 7)
	if limited || len(regions) != 1 || regions[0].start != 0 || regions[0].end != 5000 {
		t.Fatalf("last unaligned full window was missed: %+v / %t", regions, limited)
	}
	body := make([]byte, 10*12288)
	for i := 0; i < 10; i++ {
		copy(body[i*12288:], nativeAuditAlphabet(4096))
	}
	data, f := nativeAuditELF(t, body)
	a, b := &NativeScanReport{}, &NativeScanReport{}
	scanNativeELFSections(a, f, data)
	scanNativeELFSections(b, f, data)
	if len(a.Findings) != nativeSectionAuditFindings || len(nativeAuditFindings(a, "elf-section-entropy-measurement")) != nativeSectionAuditFindings-1 || !nativeReportHasID(a, "elf-section-audit-limited") {
		t.Fatalf("output cap or coverage disclosure lost: %+v", a.Findings)
	}
	first, _ := json.Marshal(a)
	second, _ := json.Marshal(b)
	if !bytes.Equal(first, second) {
		t.Fatal("audit output is not deterministic")
	}
	large := make([]byte, nativeSectionAuditPerSection+nativeSectionWindow)
	copy(large[nativeSectionAuditPerSection:], nativeAuditAlphabet(nativeSectionWindow))
	largeData, largeELF := nativeAuditELF(t, large)
	c := &NativeScanReport{}
	scanNativeELFSections(c, largeELF, largeData)
	if len(nativeAuditFindings(c, "elf-section-entropy-measurement")) != 0 || !nativeReportHasID(c, "elf-section-audit-limited") {
		t.Fatal("uninspected tail was assessed or byte limit was hidden")
	}
}

func TestNativeELFSectionAuditSkipsNonloadableAndAliasedRanges(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags elf.SectionFlag
		typ   elf.SectionType
	}{
		{"debug/nonalloc", 0, elf.SHT_PROGBITS},
		{"NOBITS", elf.SHF_ALLOC, elf.SHT_NOBITS},
		{"compressed", elf.SHF_ALLOC | elf.SHF_COMPRESSED, elf.SHT_PROGBITS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, f := nativeAuditELF(t, nativeAuditAlphabet(8192))
			f.Sections[2].Flags, f.Sections[2].Type = tc.flags, tc.typ
			r := &NativeScanReport{}
			scanNativeELFSections(r, f, data)
			if len(r.Findings) != 0 {
				t.Fatalf("excluded section measured: %+v", r.Findings)
			}
		})
	}
	data, f := nativeAuditELF(t, nativeAuditAlphabet(8192))
	alias := *f.Sections[2]
	partialAlias := alias
	partialAlias.Offset, partialAlias.Size = alias.Offset+2048, alias.Size-2048
	f.Sections = append(f.Sections, &alias, &partialAlias)
	r := &NativeScanReport{}
	scanNativeELFSections(r, f, data)
	if len(r.Findings) != 1 {
		t.Fatalf("overlapping section headers duplicated measurement: %+v", r.Findings)
	}
}

func nativeAuditEmbeddedELF(order binary.ByteOrder) []byte {
	data := make([]byte, 128)
	copy(data, []byte{0x7f, 'E', 'L', 'F', 1, 1, 1})
	if order == binary.BigEndian {
		data[5] = 2
	}
	order.PutUint16(data[16:], uint16(elf.ET_DYN))
	order.PutUint16(data[18:], uint16(elf.EM_ARM))
	order.PutUint32(data[20:], 1)
	order.PutUint32(data[28:], 52)
	order.PutUint16(data[40:], 52)
	order.PutUint16(data[42:], 32)
	order.PutUint16(data[44:], 1)
	order.PutUint32(data[52:], uint32(elf.PT_LOAD))
	order.PutUint32(data[60:], 0x1000)
	order.PutUint32(data[68:], uint32(len(data)))
	order.PutUint32(data[72:], uint32(len(data)))
	order.PutUint32(data[76:], uint32(elf.PF_R|elf.PF_X))
	order.PutUint32(data[80:], 4096)
	return data
}

func TestNativeELFSectionAuditValidatesEmbeddedImages(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		image := nativeAuditEmbeddedELF(order)
		extent, arch, valid := nativeEmbeddedLoadableELF(image)
		if !valid || extent != uint64(len(image)) || arch != "arm" {
			t.Fatalf("valid embedded ELF rejected: %d/%s/%t", extent, arch, valid)
		}
	}
	image64 := nativeELFFixture(nil, nil)
	if _, _, valid := nativeEmbeddedLoadableELF(image64); !valid {
		t.Fatal("valid ELF64 load bounds rejected")
	}
	body := make([]byte, 1024)
	copy(body[64:], nativeAuditEmbeddedELF(binary.LittleEndian))
	data, f := nativeAuditELF(t, body)
	r := &NativeScanReport{}
	scanNativeELFSections(r, f, data)
	images := nativeAuditFindings(r, "elf-embedded-loadable-image")
	if len(images) != 1 || images[0].FileOffset == nil || *images[0].FileOffset != 256+64 || images[0].Severity != "info" || images[0].Assessment != "inventory" {
		t.Fatalf("embedded inventory offset/assessment lost: %+v", images)
	}
	f.Sections[2].Flags |= elf.SHF_EXECINSTR
	code := &NativeScanReport{}
	scanNativeELFSections(code, f, data)
	if nativeReportHasID(code, "elf-embedded-loadable-image") {
		t.Fatal("ELF-looking code/literal bytes became an embedded file")
	}
}

func TestNativeELFSectionAuditRejectsInvalidEmbeddedMagic(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"debug object", func(b []byte) { binary.LittleEndian.PutUint16(b[16:], uint16(elf.ET_REL)) }},
		{"version", func(b []byte) { b[6] = 0 }},
		{"no code", func(b []byte) { binary.LittleEndian.PutUint32(b[76:], uint32(elf.PF_R)) }},
		{"load beyond file", func(b []byte) { binary.LittleEndian.PutUint32(b[68:], 4096) }},
		{"file exceeds memory", func(b []byte) { binary.LittleEndian.PutUint32(b[72:], 1) }},
		{"entry outside file", func(b []byte) { binary.LittleEndian.PutUint32(b[24:], 0x2001) }},
		{"ph table overflow", func(b []byte) { binary.LittleEndian.PutUint32(b[28:], 0xfffffff0) }},
		{"unbounded ph count", func(b []byte) { binary.LittleEndian.PutUint16(b[44:], 65535) }},
		{"bad alignment", func(b []byte) { binary.LittleEndian.PutUint32(b[80:], 3) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := nativeAuditEmbeddedELF(binary.LittleEndian)
			tc.mutate(image)
			if _, _, valid := nativeEmbeddedLoadableELF(image); valid {
				t.Fatal("invalid/debug ELF counted as loadable image")
			}
		})
	}
	image := nativeAuditEmbeddedELF(binary.LittleEndian)
	for n := 0; n < len(image); n++ {
		if _, _, valid := nativeEmbeddedLoadableELF(image[:n]); valid {
			t.Fatalf("truncated image of %d bytes was accepted", n)
		}
	}
	data, f := nativeAuditELF(t, []byte("documentation \x7fELF magic without an image"+strings.Repeat("padding", 30)))
	r := &NativeScanReport{}
	scanNativeELFSections(r, f, data)
	if nativeReportHasID(r, "elf-embedded-loadable-image") {
		t.Fatal("magic-only reference became embedded image")
	}
	f.Sections[2].Offset = ^uint64(0) - 3
	f.Sections[2].Size = 1024
	scanNativeELFSections(&NativeScanReport{}, f, data) // must remain bounded and not panic
}

func TestNativeELFSectionAuditSkipsValidatedCertificateData(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "native audit test"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(86400, 0), ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: nativeAuditAlphabet(8192)}}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range [][]byte{append(append([]byte(nil), der...), 0, 0), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})} {
		if !nativeSectionCertificateOnly(body) {
			t.Fatal("validated X.509 certificate data not recognized")
		}
		data, f := nativeAuditELF(t, body)
		r := &NativeScanReport{}
		scanNativeELFSections(r, f, data)
		if len(r.Findings) != 0 {
			t.Fatalf("ordinary trust material became an entropy/blob finding: %+v", r.Findings)
		}
	}
	if nativeSectionCertificateOnly([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")) {
		t.Fatal("invalid PEM marker suppressed arbitrary content")
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	joined := append(append(append([]byte(nil), certPEM...), []byte("arbitrary bytes between certificates\n")...), certPEM...)
	if nativeSectionCertificateOnly(joined) {
		t.Fatal("PEM decoder skipped non-certificate content between valid certificates")
	}
}
