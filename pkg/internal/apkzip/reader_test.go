package apkzip

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"testing"
)

type testEntry struct {
	name  string
	data  []byte
	extra []byte
}

func rawArchive(t *testing.T, entries ...testEntry) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, entry := range entries {
		fh := &zip.FileHeader{Name: entry.name, Method: zip.Store, CRC32: crc32.ChecksumIEEE(entry.data), CompressedSize64: uint64(len(entry.data)), UncompressedSize64: uint64(len(entry.data)), Extra: entry.extra}
		f, err := w.CreateRaw(fh)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func shortZIP64(n int) []byte {
	out := make([]byte, 4+n)
	binary.LittleEndian.PutUint16(out, 1)
	binary.LittleEndian.PutUint16(out[2:], uint16(n))
	for i := 4; i < len(out); i++ {
		out[i] = byte(i + 1)
	}
	return out
}

func directoryOffset(data []byte) int { return int(binary.LittleEndian.Uint32(data[len(data)-6:])) }

func sentinelSizes(data []byte, cd int) {
	binary.LittleEndian.PutUint32(data[cd+20:], 0xffffffff)
	binary.LittleEndian.PutUint32(data[cd+24:], 0xffffffff)
}

func readEntry(t *testing.T, f *zip.File) []byte {
	t.Helper()
	r, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestUnneededShortZIP64IsIgnoredAndRecorded(t *testing.T) {
	for _, n := range []int{1, 5, 7} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			want := bytes.Repeat([]byte{0x5a}, 250)
			data := rawArchive(t, testEntry{"okhttp3/internal/x.class", want, shortZIP64(n)})
			before := sha256.Sum256(data)
			r, err := NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				t.Fatal(err)
			}
			if r.Recovery.MalformedZIP64Entries != 1 || r.Recovery.EmptyZIP64Entries != 0 {
				t.Fatalf("recovery=%+v", r.Recovery)
			}
			if !bytes.Equal(readEntry(t, r.File[0]), want) {
				t.Fatal("entry data changed")
			}
			if sha256.Sum256(data) != before {
				t.Fatal("source changed")
			}
		})
	}
}

func TestRequiredShortZIP64RecoversOnlyVerifiedEmptyStore(t *testing.T) {
	for _, n := range []int{1, 5, 7} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			data := rawArchive(t, testEntry{"assets/flutter_assets/vm_snapshot_fake", nil, shortZIP64(n)}, testEntry{"AndroidManifest.xml", []byte("manifest"), nil})
			cd := directoryOffset(data)
			sentinelSizes(data, cd)
			if _, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); !errors.Is(err, zip.ErrFormat) {
				t.Fatalf("strict error=%v", err)
			}
			before := sha256.Sum256(data)
			r, err := NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				t.Fatal(err)
			}
			if r.Recovery.MalformedZIP64Entries != 1 || r.Recovery.EmptyZIP64Entries != 1 {
				t.Fatalf("recovery=%+v", r.Recovery)
			}
			if len(r.File) != 2 || len(readEntry(t, r.File[0])) != 0 || string(readEntry(t, r.File[1])) != "manifest" {
				t.Fatal("entry inventory changed")
			}
			if sha256.Sum256(data) != before {
				t.Fatal("source changed")
			}
		})
	}
}

func TestRequiredZIP64NeverGuessesNonemptyOrAmbiguousData(t *testing.T) {
	cases := []struct {
		name string
		edit func([]byte, int)
	}{
		{"nonempty", func(b []byte, cd int) { binary.LittleEndian.PutUint32(b[18:], 1) }},
		{"descriptor", func(b []byte, cd int) {
			binary.LittleEndian.PutUint16(b[6:], 8)
			binary.LittleEndian.PutUint16(b[cd+8:], 8)
		}},
		{"encrypted", func(b []byte, cd int) {
			binary.LittleEndian.PutUint16(b[6:], 1)
			binary.LittleEndian.PutUint16(b[cd+8:], 1)
		}},
		{"deflate", func(b []byte, cd int) {
			binary.LittleEndian.PutUint16(b[8:], zip.Deflate)
			binary.LittleEndian.PutUint16(b[cd+10:], zip.Deflate)
		}},
		{"CRC", func(b []byte, cd int) { binary.LittleEndian.PutUint32(b[14:], 1) }},
		{"name", func(b []byte, cd int) { b[30] = 'z' }},
		{"offset", func(b []byte, cd int) { binary.LittleEndian.PutUint32(b[cd+42:], 0xffffffff) }},
		{"onlyOneSentinel", func(b []byte, cd int) { binary.LittleEndian.PutUint32(b[cd+20:], 0) }},
		{"unindexedBoundary", func(b []byte, cd int) { binary.LittleEndian.PutUint16(b[28:], 0) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := rawArchive(t, testEntry{"assets/fake", nil, shortZIP64(7)}, testEntry{"classes.dex", []byte("real"), nil})
			cd := directoryOffset(data)
			sentinelSizes(data, cd)
			tc.edit(data, cd)
			if r, err := NewReader(bytes.NewReader(data), int64(len(data))); err == nil || r != nil {
				t.Fatalf("accepted ambiguous archive: r=%v err=%v", r, err)
			}
		})
	}
}

func TestMissingRequiredZIP64RecoversVerifiedEmptyWithoutTag(t *testing.T) {
	data := rawArchive(t, testEntry{"assets/fake", nil, nil}, testEntry{"classes.dex", []byte("real"), nil})
	sentinelSizes(data, directoryOffset(data))
	r, err := NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if r.Recovery.EmptyZIP64Entries != 1 || len(readEntry(t, r.File[0])) != 0 {
		t.Fatalf("recovery=%+v", r.Recovery)
	}
}

func TestValidRequiredZIP64RetainsSizes(t *testing.T) {
	extra := make([]byte, 20)
	binary.LittleEndian.PutUint16(extra, 1)
	binary.LittleEndian.PutUint16(extra[2:], 16)
	binary.LittleEndian.PutUint64(extra[4:], 4)
	binary.LittleEndian.PutUint64(extra[12:], 4)
	data := rawArchive(t, testEntry{"classes.dex", []byte("real"), extra})
	sentinelSizes(data, directoryOffset(data))
	r, err := NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if r.Recovery.MalformedZIP64Entries != 0 || string(readEntry(t, r.File[0])) != "real" {
		t.Fatalf("recovery=%+v", r.Recovery)
	}
}

func TestPartialZIP64NonzeroValueCannotBeOverridden(t *testing.T) {
	extra := make([]byte, 12)
	binary.LittleEndian.PutUint16(extra, 1)
	binary.LittleEndian.PutUint16(extra[2:], 8)
	binary.LittleEndian.PutUint64(extra[4:], 5)
	data := rawArchive(t, testEntry{"assets/fake", nil, extra}, testEntry{"classes.dex", []byte("real"), nil})
	sentinelSizes(data, directoryOffset(data))
	if _, err := NewReader(bytes.NewReader(data), int64(len(data))); err == nil {
		t.Fatal("accepted a nonzero required size")
	}
}

func TestDuplicateRequiredZIP64CannotBeOverriddenByEmptyRecovery(t *testing.T) {
	for _, size := range []uint64{0, 5} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			complete := make([]byte, 20)
			binary.LittleEndian.PutUint16(complete, 1)
			binary.LittleEndian.PutUint16(complete[2:], 16)
			binary.LittleEndian.PutUint64(complete[4:], size)
			binary.LittleEndian.PutUint64(complete[12:], size)
			extra := append(shortZIP64(7), complete...)
			data := rawArchive(t, testEntry{"assets/fake", nil, extra}, testEntry{"classes.dex", []byte("real"), nil})
			sentinelSizes(data, directoryOffset(data))
			if r, err := NewReader(bytes.NewReader(data), int64(len(data))); err == nil || r != nil {
				t.Fatalf("accepted duplicate required ZIP64 tags: r=%v err=%v", r, err)
			}
		})
	}
}

func TestRecoveryValidatesEOCDAndDirectory(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func([]byte, int)
	}{
		{"count", func(b []byte, cd int) {
			binary.LittleEndian.PutUint16(b[len(b)-12:], 3)
			binary.LittleEndian.PutUint16(b[len(b)-14:], 3)
		}},
		{"directorySize", func(b []byte, cd int) { binary.LittleEndian.PutUint32(b[len(b)-10:], 1) }},
		{"signature", func(b []byte, cd int) { b[cd+46+len("assets/fake")+len(shortZIP64(7))] = '!' }},
		{"disk", func(b []byte, cd int) { binary.LittleEndian.PutUint16(b[len(b)-18:], 1) }},
		{"entryDisk", func(b []byte, cd int) { binary.LittleEndian.PutUint16(b[cd+34:], 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := rawArchive(t, testEntry{"assets/fake", nil, shortZIP64(7)}, testEntry{"classes.dex", []byte("real"), nil})
			cd := directoryOffset(data)
			sentinelSizes(data, cd)
			tc.edit(data, cd)
			if _, err := NewReader(bytes.NewReader(data), int64(len(data))); err == nil {
				t.Fatal("accepted corrupt directory")
			}
		})
	}
}

func TestEOCDDecoysInBodyAndCommentDoNotSelectFakeDirectory(t *testing.T) {
	decoy := make([]byte, 22)
	binary.LittleEndian.PutUint32(decoy, 0x06054b50)
	binary.LittleEndian.PutUint32(decoy[16:], 0xffffffff)
	data := rawArchive(t, testEntry{"classes.dex", bytes.Repeat(decoy, 182), shortZIP64(7)})
	binary.LittleEndian.PutUint16(data[len(data)-2:], uint16(len(decoy)))
	data = append(data, decoy...)
	before := sha256.Sum256(data)
	r, err := NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.File) != 1 || len(readEntry(t, r.File[0])) != 182*22 || r.Recovery.MalformedZIP64Entries != 1 {
		t.Fatalf("wrong directory/recovery: %+v", r.Recovery)
	}
	if sha256.Sum256(data) != before {
		t.Fatal("source changed")
	}
}

func TestRecoveryPreservesCRCValidation(t *testing.T) {
	data := rawArchive(t, testEntry{"assets/fake", nil, shortZIP64(7)}, testEntry{"classes.dex", []byte("real"), nil})
	cd := directoryOffset(data)
	sentinelSizes(data, cd)
	secondLocal := 30 + len("assets/fake") + len(shortZIP64(7))
	data[secondLocal+30+len("classes.dex")] = '!'
	r, err := NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := r.File[1].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = io.ReadAll(f); !errors.Is(err, zip.ErrChecksum) {
		t.Fatalf("CRC error=%v", err)
	}
}

func TestEvidenceIsBoundedAndOpenReaderClosesFile(t *testing.T) {
	entries := make([]testEntry, 70)
	for i := range entries {
		entries[i] = testEntry{fmt.Sprintf("assets/%03d/%s", i, string(bytes.Repeat([]byte{'a'}, 600))), nil, shortZIP64(1)}
	}
	data := rawArchive(t, entries...)
	name := filepath.Join(t.TempDir(), "sample.apk")
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReader(name)
	if err != nil {
		t.Fatal(err)
	}
	if r.Recovery.MalformedZIP64Entries != 70 || len(r.Recovery.EntryNames) != 64 || len(r.Recovery.EntryNames[0]) != 512 {
		t.Fatalf("unbounded evidence: %+v", r.Recovery)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
}
