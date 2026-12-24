package apkloader

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"mega-analyzer/pkg/internal/apkzip"
)

func TestArchiveDEXInventorySeparatesEmptyHeadersFromInvalidFiles(t *testing.T) {
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	header := make([]byte, 112)
	copy(header, "dex\n035\x00")
	binary.LittleEndian.PutUint32(header[32:], 112)
	binary.LittleEndian.PutUint32(header[36:], 112)
	binary.LittleEndian.PutUint32(header[40:], 0x12345678)
	truncated := append([]byte(nil), header...)
	binary.LittleEndian.PutUint32(truncated[32:], 0xffffffff)
	invalidMagic := append([]byte(nil), header...)
	copy(invalidMagic, "dex\n999\x00")
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{"AndroidManifest.xml", []byte("<manifest/>")},
		{"classes.dex", header},
		{"classes2.dex", []byte("broken dex")},
		{"classes3.dex", truncated},
		{"classes4.dex", invalidMagic},
		{"assets/classes3.dex", header},
	} {
		file, err := writer.Create(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()))
	if err != nil {
		t.Fatal(err)
	}
	info := InspectAPKEntries(reader.File)
	if info == nil || info.DEXEntries != 4 || info.EmptyDEXEntries != 1 {
		t.Fatalf("invalid or embedded DEX inflated primary padding inventory: %+v", info)
	}
}

func TestInspectAPKArchiveCountsNinePatchResourceNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture.apk")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	stamp := time.Date(1981, 1, 1, 1, 1, 2, 0, time.UTC)
	for _, name := range []string{"AndroidManifest.xml", "res/ab.9.png", "res/K2.xml", "res/drawable/c.png", "res/long.png"} {
		if _, err := writer.CreateHeader(&zip.FileHeader{Name: name, Modified: stamp}); err != nil {
			file.Close()
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	info := InspectAPKArchive(path)
	if info == nil || info.ResourceFiles != 4 || info.ShortFlatResources != 2 ||
		info.UniformDOSTimestamp != "1981-01-01 01:01:02" {
		t.Fatalf("incorrect ZIP metadata: %+v", info)
	}
}

func TestAPKArchiveEvidenceUsesPortablePaths(t *testing.T) {
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	if _, err := writer.Create("AndroidManifest.xml"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(data.Bytes()), int64(data.Len()))
	if err != nil {
		t.Fatal(err)
	}
	const decoy = `\lib\arm64-v8a\libsample.so`
	const recovered = `assets\nested\item`
	archive.File = append(archive.File, &zip.File{FileHeader: zip.FileHeader{Name: decoy}})
	reader := &apkzip.Reader{Reader: archive, Recovery: apkzip.RecoveryInfo{
		MalformedZIP64Entries: 1, EntryNames: []string{recovered},
		EmptyZIP64Entries: 1, EmptyEntryNames: []string{recovered},
	}}
	info := InspectRecoveredAPKEntries(reader)
	if info == nil || info.ShadowedCriticalEntries != 1 || info.LeadingSlashEntries != 1 ||
		len(info.DecoyZIPEntries) != 1 || info.DecoyZIPEntries[0] != "/lib/arm64-v8a/libsample.so" ||
		len(info.MalformedZIP64ExtraEntryNames) != 1 || info.MalformedZIP64ExtraEntryNames[0] != "assets/nested/item" ||
		len(info.EmptyZIP64EntryNames) != 1 || info.EmptyZIP64EntryNames[0] != "assets/nested/item" {
		t.Fatalf("incorrect archive path evidence: %+v", info)
	}
	if archive.File[1].Name != decoy || reader.Recovery.EntryNames[0] != recovered || reader.Recovery.EmptyEntryNames[0] != recovered {
		t.Fatal("report formatting rewrote underlying ZIP entry identities")
	}
}

func TestInspectAPKEntriesIncludesCriticalPathAndRootedDecoys(t *testing.T) {
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	for _, name := range []string{"AndroidManifest.xml", "classes.dex", "resources.arsc", "AndroidManifest.xml/fake.class", "/classes.dex/fake.class", "resources.arsc/fake.class", "res/styles.xml\"/AndroidManifest.xml"} {
		entry, err := writer.CreateHeader(&zip.FileHeader{Name: name, Flags: 0x801})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte("fixture")); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(data.Bytes()), int64(data.Len()))
	if err != nil {
		t.Fatal(err)
	}
	info := InspectAPKEntries(reader.File)
	if info == nil || info.ManifestDescendants != 1 || info.DEXDescendants != 1 || info.ResourceTableDescendants != 1 || info.LeadingSlashEntries != 1 || info.NestedManifestEntries != 1 || info.EncryptedFlagEntries != 7 {
		t.Fatalf("incomplete archive inventory: %+v", info)
	}
}
