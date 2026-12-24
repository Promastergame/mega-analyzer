package apkloader

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"mega-analyzer/pkg/internal/boundedfile"
	"mega-analyzer/pkg/internal/testutil"
	"mega-analyzer/pkg/internal/types"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func securityZIP(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range entries {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func runSecurityZIP(t *testing.T, data []byte, dest string) (*Extractor, error) {
	t.Helper()
	path := filepath.Join(testutil.TempDir(t), "input.apk")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	e := NewExtractor()
	return e, e.extractZipSafe(context.Background(), path, dest)
}

func TestArchiveTraversalAlertsAndSafeExtraction(t *testing.T) {
	dest := filepath.Join(testutil.TempDir(t), "output")
	bad := []string{"../outside", "a/../inside", `a\..\outside`, `C:\outside`, "asset.svg:stream"}
	// Safe noncritical paths retain Info-ZIP normalization. Noncanonical
	// critical APK paths are reported as parser decoys and never extracted.
	normalized := []string{"/absolute", `\\server\share\file`, `a//b.txt`}
	decoys := []string{"//AndroidManifest.xml", "/classes.dex"}
	entries := map[string]string{"assets/normal.svg": "<svg/>"}
	for _, name := range bad {
		entries[name] = "ignored"
	}
	for _, name := range normalized {
		entries[name] = "duplicate"
	}
	for _, name := range decoys {
		entries[name] = "decoy"
	}
	e, err := runSecurityZIP(t, securityZIP(t, entries), dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Findings) != len(bad)+1 {
		t.Fatalf("blocked entries missing from report: %+v", e.Findings)
	}
	for _, f := range e.Findings {
		if strings.Contains(f.Reason, "[ZIP_SHADOWED_CRITICAL_ENTRIES]") && f.Severity == types.SeverityHigh {
			continue
		}
		if f.Severity != types.SeverityCritical || !strings.Contains(f.Reason, "ARCHIVE_PATH_TRAVERSAL") {
			t.Fatalf("bad alert: %+v", f)
		}
	}
	if data, err := os.ReadFile(filepath.Join(dest, "assets", "normal.svg")); err != nil || string(data) != "<svg/>" {
		t.Fatal("safe file lost", err)
	}
	for _, name := range []string{"absolute", filepath.Join("server", "share", "file"), filepath.Join("a", "b.txt")} {
		if _, err := os.Stat(filepath.Join(dest, filepath.FromSlash(name))); err != nil {
			t.Fatalf("normalized entry %q was not extracted: %v", name, err)
		}
	}
	for _, name := range []string{"AndroidManifest.xml", "classes.dex"} {
		if _, err := os.Stat(filepath.Join(dest, name)); !os.IsNotExist(err) {
			t.Fatalf("critical parser decoy was extracted: %s", name)
		}
	}
	files := 0
	filepath.WalkDir(dest, func(_ string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			files++
		}
		return err
	})
	if files != 1+len(normalized) {
		t.Fatalf("unexpected extracted file count: %d", files)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "outside")); !os.IsNotExist(err) {
		t.Fatal("entry escaped extraction root")
	}
}

func TestArchiveLongPathsAreCoverageLimitsNotTraversal(t *testing.T) {
	dest := testutil.TempDir(t)
	longComponent := "assets/" + strings.Repeat("a", 121) + ".bin"
	longPath := strings.Repeat("assets/", 35) + "payload.bin"
	e, err := runSecurityZIP(t, securityZIP(t, map[string]string{
		longComponent: "not extracted",
		longPath:      "not extracted",
		"classes.dex": "readable code",
	}), dest)
	if err != nil {
		t.Fatal(err)
	}
	if e.SkippedAPKEntries() != 0 {
		t.Fatalf("skipped entries = %d, want 0 after safe relocation", e.SkippedAPKEntries())
	}
	if len(e.Findings) != 1 || e.Findings[0].Severity != types.SeverityInfo ||
		!strings.Contains(e.Findings[0].Reason, "ARCHIVE_PATH_LIMIT_ENTRIES_RELOCATED") {
		t.Fatalf("long names incorrectly reported as traversal: %+v", e.Findings)
	}
	if body, err := os.ReadFile(filepath.Join(dest, "classes.dex")); err != nil || string(body) != "readable code" {
		t.Fatalf("readable code was not retained: %q, %v", body, err)
	}
	longDir := filepath.Join(dest, "__mega_longpath__")
	entries, err := os.ReadDir(longDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("safe overlong members were not relocated: entries=%d err=%v", len(entries), err)
	}
}

func TestArchiveLongTraversalPathStillAlerts(t *testing.T) {
	name := "../" + strings.Repeat("a", 250)
	e, err := runSecurityZIP(t, securityZIP(t, map[string]string{name: "blocked"}), testutil.TempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Findings) != 1 || e.Findings[0].Severity != types.SeverityCritical ||
		!strings.Contains(e.Findings[0].Reason, "ARCHIVE_PATH_TRAVERSAL") {
		t.Fatalf("long traversal path lost its security alert: %+v", e.Findings)
	}
}

func TestArchiveJunkEntryNameSkippedWithoutFinding(t *testing.T) {
	dest := testutil.TempDir(t)
	e, err := runSecurityZIP(t, securityZIP(t, map[string]string{`\`: "junk", "res/ok.txt": "ok"}), dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Findings) != 0 {
		t.Fatalf("junk entry name reported as traversal: %+v", e.Findings)
	}
	if data, err := os.ReadFile(filepath.Join(dest, "res", "ok.txt")); err != nil || string(data) != "ok" {
		t.Fatal("safe file lost", err)
	}
}

func TestWindowsIllegalEntryCharactersAreSanitized(t *testing.T) {
	if got := sanitizeWindowsSegment(`styles.xml"`); got != "styles.xml_" {
		t.Fatalf("illegal Windows filename character was not sanitized: %q", got)
	}
	if got := sanitizeWindowsSegment("drawable?name*"); got != "drawable_name_" {
		t.Fatalf("multiple illegal Windows filename characters were not sanitized: %q", got)
	}
}

func TestPrepareXAPKWithUnsupportedNestedManifestKeepsDEX(t *testing.T) {
	root := testutil.TempDir(t)
	inner := securityZIP(t, map[string]string{
		"AndroidManifest.xml": "<manifest package=\"test.app\"/>",
		"classes.dex":         "readable code bytes",
	})
	central := bytes.Index(inner, []byte{'P', 'K', 1, 2})
	for central >= 0 {
		nameLen := int(binary.LittleEndian.Uint16(inner[central+28:]))
		extraLen := int(binary.LittleEndian.Uint16(inner[central+30:]))
		commentLen := int(binary.LittleEndian.Uint16(inner[central+32:]))
		name := string(inner[central+46 : central+46+nameLen])
		if name == "AndroidManifest.xml" {
			binary.LittleEndian.PutUint16(inner[central+10:], 99)
			break
		}
		next := central + 46 + nameLen + extraLen + commentLen
		if next+4 > len(inner) || !bytes.Equal(inner[next:next+4], []byte{'P', 'K', 1, 2}) {
			central = -1
		} else {
			central = next
		}
	}
	if central < 0 {
		t.Fatal("manifest central-directory entry missing")
	}
	bundle := securityZIP(t, map[string]string{"assets/base.apk": string(inner)})
	input := filepath.Join(root, "sample.xapk")
	if err := os.WriteFile(input, bundle, 0600); err != nil {
		t.Fatal(err)
	}

	extractor := NewExtractor()
	prepared, err := extractor.PrepareInputWithOptions(context.Background(), input, PrepareOptions{SkipInvalidAPKResources: true})
	if err != nil {
		t.Fatalf("unsupported nested manifest blocked readable DEX analysis: %v", err)
	}
	if body, err := os.ReadFile(filepath.Join(prepared, "classes.dex")); err != nil || string(body) != "readable code bytes" {
		t.Fatalf("nested DEX was not extracted: %v", err)
	}
	if extractor.SkippedAPKEntries() != 0 {
		t.Fatalf("recovered nested manifest counted as skipped: %d", extractor.SkippedAPKEntries())
	}
	if body, err := os.ReadFile(filepath.Join(prepared, "AndroidManifest.xml")); err != nil || !strings.Contains(string(body), "test.app") {
		t.Fatalf("nested manifest was not recovered: %q (%v)", body, err)
	}
	if len(extractor.Findings) == 0 || !strings.Contains(extractor.Findings[len(extractor.Findings)-1].Reason, "ARCHIVE_MANIFEST_ENTRY_RECOVERED") {
		t.Fatalf("missing manifest recovery finding: %+v", extractor.Findings)
	}
	if err := extractor.Cleanup(prepared); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveRejectsMaliciousMetadataBeforeWriting(t *testing.T) {
	for _, tc := range []struct {
		name  string
		patch func([]byte, int)
		want  error
	}{
		{"unsupported compression", func(b []byte, pos int) { binary.LittleEndian.PutUint16(b[pos+10:], 99) }, zip.ErrAlgorithm},
		{"oversized XML", func(b []byte, pos int) { binary.LittleEndian.PutUint32(b[pos+24:], maxXMLBytes+1) }, errZipBomb},
		{"impossible declared size", func(b []byte, pos int) { binary.LittleEndian.PutUint32(b[pos+24:], 1) }, zip.ErrFormat},
		{"checksum", func(b []byte, pos int) { b[pos+16] ^= 0xff }, zip.ErrChecksum},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := securityZIP(t, map[string]string{"res/xml/test.xml": "<xml>some content</xml>"})
			pos := bytes.Index(data, []byte{'P', 'K', 1, 2})
			tc.patch(data, pos)
			dest := testutil.TempDir(t)
			e, err := runSecurityZIP(t, data, dest)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if len(e.Findings) != 1 {
				t.Fatalf("error not recorded as finding: %+v", e.Findings)
			}
			entries, err := os.ReadDir(dest)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range entries {
				if !d.IsDir() {
					t.Fatalf("partial file remains: %s", d.Name())
				}
			}
			if _, err := os.Stat(filepath.Join(dest, "res", "xml", "test.xml")); !os.IsNotExist(err) {
				t.Fatal("invalid entry was committed")
			}
		})
	}
}

func TestAPKAnalysisSkipsUnreadableResourcesButRejectsDamagedDEX(t *testing.T) {
	const (
		bad       = "resources.arsc/layout/unreadable.xml"
		encrypted = "res/drawable/unreadable.png"
		dex       = "classes.dex"
	)
	for _, damaged := range []string{bad, dex} {
		t.Run(damaged, func(t *testing.T) {
			data := securityZIP(t, map[string]string{
				bad: "<example/>", encrypted: "opaque", dex: "fixture",
			})
			central := []byte{'P', 'K', 1, 2}
			for off := bytes.Index(data, central); off >= 0; {
				size := int(binary.LittleEndian.Uint16(data[off+28:]))
				name := string(data[off+46 : off+46+size])
				switch name {
				case damaged:
					data[off+16] ^= 0xff
				case encrypted:
					data[off+8] |= 1
				}
				start := off + 46 + size
				next := bytes.Index(data[start:], central)
				if next < 0 {
					break
				}
				off = start + next
			}
			root := testutil.TempDir(t)
			input, dest := filepath.Join(root, "input.apk"), filepath.Join(root, "extracted")
			if err := os.WriteFile(input, data, 0600); err != nil {
				t.Fatal(err)
			}
			extractor := NewExtractor()
			err := extractor.extractZip(context.Background(), input, dest, true)
			if damaged == dex {
				if !errors.Is(err, zip.ErrChecksum) {
					t.Fatalf("damaged DEX was accepted: %v", err)
				}
				return
			}
			if err != nil || extractor.SkippedAPKResources() != 1 || len(extractor.Findings) != 2 {
				t.Fatalf("recovery mismatch: %v / %+v", err, extractor.Findings)
			}
			if out, err := os.ReadFile(filepath.Join(dest, dex)); err != nil || string(out) != "fixture" {
				t.Fatalf("verified DEX was lost: %v", err)
			}
			if out, err := os.ReadFile(filepath.Join(dest, encrypted)); err != nil || string(out) != "opaque" {
				t.Fatalf("fake-encrypted resource was not recovered: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dest, bad)); !os.IsNotExist(err) {
				t.Fatalf("damaged resource was committed")
			}
		})
	}
}

func TestAPKAnalysisSkipsUnreadableNonCodeEntriesButKeepsDEX(t *testing.T) {
	for _, mode := range []string{"encrypted", "unsupported_method", "manifest_method"} {
		t.Run(mode, func(t *testing.T) {
			data := securityZIP(t, map[string]string{
				"AndroidManifest.xml": "<manifest/>",
				"classes.dex":         "verified code bytes",
				"assets/payload.bin":  "optional payload",
			})
			reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				t.Fatal(err)
			}
			var target *zip.File
			switch mode {
			case "encrypted", "unsupported_method":
				for _, f := range reader.File {
					if f.Name == "assets/payload.bin" {
						target = f
						break
					}
				}
			case "manifest_method":
				for _, f := range reader.File {
					if f.Name == "AndroidManifest.xml" {
						target = f
						break
					}
				}
			}
			if target == nil {
				t.Fatal("test entry missing")
			}
			central := bytes.Index(data, []byte{'P', 'K', 1, 2})
			localHeaderOffset := -1
			for central >= 0 {
				nameLen := int(binary.LittleEndian.Uint16(data[central+28:]))
				extraLen := int(binary.LittleEndian.Uint16(data[central+30:]))
				commentLen := int(binary.LittleEndian.Uint16(data[central+32:]))
				name := string(data[central+46 : central+46+nameLen])
				if name == target.Name {
					localHeaderOffset = int(binary.LittleEndian.Uint32(data[central+42:]))
					if mode == "encrypted" {
						data[central+8] |= 1
						local := localHeaderOffset
						data[local+6] |= 1
						localNameLen := int(binary.LittleEndian.Uint16(data[local+26:]))
						localExtraLen := int(binary.LittleEndian.Uint16(data[local+28:]))
						dataOffset := local + 30 + localNameLen + localExtraLen
						data[dataOffset] ^= 0xff
					} else {
						binary.LittleEndian.PutUint16(data[central+10:], 99)
					}
					break
				}
				next := central + 46 + nameLen + extraLen + commentLen
				if next+4 > len(data) || !bytes.Equal(data[next:next+4], []byte{'P', 'K', 1, 2}) {
					central = -1
				} else {
					central = next
				}
			}
			if localHeaderOffset < 0 {
				t.Fatal("target central-directory entry missing")
			}

			root := testutil.TempDir(t)
			input, dest := filepath.Join(root, "input.apk"), filepath.Join(root, "extracted")
			if err := os.WriteFile(input, data, 0600); err != nil {
				t.Fatal(err)
			}
			extractor := NewExtractor()
			if err := extractor.extractZip(context.Background(), input, dest, true); err != nil {
				t.Fatalf("optional APK entry blocked code analysis: %v", err)
			}
			wantSkipped := 1
			if mode == "manifest_method" {
				wantSkipped = 0 // actual XML is recoverable despite the CD method
				body, readErr := os.ReadFile(filepath.Join(dest, "AndroidManifest.xml"))
				if readErr != nil || string(body) != "<manifest/>" {
					t.Fatalf("manifest was not recovered: %q (%v)", body, readErr)
				}
			}
			if mode == "unsupported_method" {
				// The body is stored plain under a bogus CD method: CRC
				// verification recovers it (mislabelled-entry recovery),
				// so it is neither skipped nor lost.
				wantSkipped = 0
				body, readErr := os.ReadFile(filepath.Join(dest, "assets", "payload.bin"))
				if readErr != nil || string(body) != "optional payload" {
					t.Fatalf("mislabelled payload was not recovered: %q (%v)", body, readErr)
				}
			}
			if got := extractor.SkippedAPKEntries(); got != wantSkipped {
				t.Fatalf("skipped entry count = %d, want %d", got, wantSkipped)
			}
			if mode == "manifest_method" && extractor.SkippedAPKResources() != 0 {
				t.Fatalf("manifest was incorrectly counted as a resource: %d", extractor.SkippedAPKResources())
			}
			if body, err := os.ReadFile(filepath.Join(dest, "classes.dex")); err != nil || string(body) != "verified code bytes" {
				t.Fatalf("readable DEX was not retained: %v", err)
			}
			if len(extractor.Findings) != 1 {
				t.Fatalf("missing archive coverage finding: %+v", extractor.Findings)
			}
		})
	}
}

func TestArchiveActualByteBudgetAndCancellation(t *testing.T) {
	data := securityZIP(t, map[string]string{"payload.bin": strings.Repeat("A", 4096)})
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	for _, cancel := range []bool{false, true} {
		dest := testutil.TempDir(t)
		if err := os.WriteFile(filepath.Join(dest, "existing"), []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dest)
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		if cancel {
			stop()
		}
		var budget atomic.Int64
		budget.Store(32)
		_, err = extractZipFile(ctx, root, r.File[0], "existing", make([]byte, 256), &budget)
		stop()
		root.Close()
		want := errZipBomb
		if cancel {
			want = context.Canceled
		}
		if !errors.Is(err, want) {
			t.Fatalf("budget/cancellation failed: %v", err)
		}
		if b, _ := os.ReadFile(filepath.Join(dest, "existing")); string(b) != "original" {
			t.Fatal("failed extraction replaced existing file")
		}
		entries, _ := os.ReadDir(dest)
		if len(entries) != 1 {
			t.Fatal("temporary file was not removed")
		}
	}
}

func TestArchiveRootRejectsExistingSymlinkEscape(t *testing.T) {
	dest, outside := testutil.TempDir(t), testutil.TempDir(t)
	if err := os.Symlink(outside, filepath.Join(dest, "assets")); err != nil {
		t.Skip("symlinks unavailable: ", err)
	}
	_, err := runSecurityZIP(t, securityZIP(t, map[string]string{"assets/ignored.txt": "ignored"}), dest)
	if err == nil {
		t.Fatal("pre-existing symlink escape accepted")
	}
	entries, _ := os.ReadDir(outside)
	if len(entries) != 0 {
		t.Fatal("file written outside root")
	}
}

func TestArchiveSymlinkEntriesBlocked(t *testing.T) {
	var data bytes.Buffer
	w := zip.NewWriter(&data)
	h := &zip.FileHeader{Name: "assets/link"}
	h.SetMode(os.ModeSymlink | 0777)
	f, err := w.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("../../outside"))
	w.Close()
	e, err := runSecurityZIP(t, data.Bytes(), testutil.TempDir(t))
	if err != nil || len(e.Findings) != 1 || !strings.Contains(e.Findings[0].Reason, "ARCHIVE_SYMLINK") {
		t.Fatalf("symlink not flagged: %v %+v", err, e.Findings)
	}
}

func TestResourceDecodeBoundedBeforeAllocation(t *testing.T) {
	path := filepath.Join(testutil.TempDir(t), "oversized.xml")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxXMLBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := decodeAndSaveManifest(path); !errors.Is(err, boundedfile.ErrLimit) {
		t.Fatalf("manifest read unbounded: %v", err)
	}
	if err := decodeAndSaveAXML(path); !errors.Is(err, boundedfile.ErrLimit) {
		t.Fatalf("resource XML read unbounded: %v", err)
	}
}

// mislabelledDeflateZIP builds a one-entry archive whose header claims
// Deflate while the body is stored plain — the repack case that kills
// standard readers with "flate: corrupt input".
func mislabelledDeflateZIP(t *testing.T, name string, body []byte, corruptCRC bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	crc := crc32.ChecksumIEEE(body)
	if corruptCRC {
		crc ^= 0xffffffff
	}
	fh := &zip.FileHeader{
		Name: name, Method: zip.Deflate, CRC32: crc,
		CompressedSize64: uint64(len(body)), UncompressedSize64: uint64(len(body)),
	}
	f, err := w.CreateRaw(fh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Regression (fakevpn.zip): a bundle whose nested APK entry is stored
// plain under a Deflate header must be CRC-recovered and analyzed, not
// abort the scan with a flate error.
func TestArchiveBundleRecoversPlainEntryMislabelledDeflate(t *testing.T) {
	inner := securityZIP(t, map[string]string{
		"AndroidManifest.xml": "<manifest package=\"test.app\"/>",
		"classes.dex":         "readable code bytes",
	})
	bundle := mislabelledDeflateZIP(t, "Button VPN(1).apk", inner, false)
	root := testutil.TempDir(t)
	input := filepath.Join(root, "fakevpn.zip")
	if err := os.WriteFile(input, bundle, 0600); err != nil {
		t.Fatal(err)
	}
	extractor := NewExtractor()
	prepared, err := extractor.PrepareInputWithOptions(context.Background(), input, PrepareOptions{SkipInvalidAPKResources: true})
	if err != nil {
		t.Fatalf("mislabelled entry blocked analysis: %v", err)
	}
	defer extractor.Cleanup(prepared)
	if body, err := os.ReadFile(filepath.Join(prepared, "classes.dex")); err != nil || string(body) != "readable code bytes" {
		t.Fatalf("nested DEX was not recovered: %q (%v)", body, err)
	}
	if extractor.SkippedAPKEntries() != 0 {
		t.Fatalf("recovered entry counted as skipped: %d", extractor.SkippedAPKEntries())
	}
	found := false
	for _, f := range extractor.Findings {
		if strings.Contains(f.Reason, "ARCHIVE_ENTRY_RECOVERED") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing mislabelled-entry recovery finding: %+v", extractor.Findings)
	}
}

// A genuinely corrupt sole entry is skipped with an honest coverage
// error, not a bare flate failure.
func TestArchiveBundleCorruptSoleEntrySkipsWithCoverageError(t *testing.T) {
	body := []byte("PK\x03\x04 not really a deflate payload at all")
	bundle := mislabelledDeflateZIP(t, "Button VPN(1).apk", body, true)
	root := testutil.TempDir(t)
	input := filepath.Join(root, "fakevpn.zip")
	if err := os.WriteFile(input, bundle, 0600); err != nil {
		t.Fatal(err)
	}
	extractor := NewExtractor()
	_, err := extractor.PrepareInputWithOptions(context.Background(), input, PrepareOptions{SkipInvalidAPKResources: true})
	if err == nil {
		t.Fatal("corrupt sole entry was accepted")
	}
	if !strings.Contains(err.Error(), "no supported analysis files") || !strings.Contains(err.Error(), "entries skipped") {
		t.Fatalf("error does not explain the skip: %v", err)
	}
	if strings.Contains(err.Error(), "flate: corrupt") {
		t.Fatalf("raw flate failure leaked as the fatal error: %v", err)
	}
	if extractor.SkippedAPKEntries() != 1 {
		t.Fatalf("skipped entries = %d, want 1", extractor.SkippedAPKEntries())
	}
}

// A ZIP under a .txt name is detected by magic bytes and analyzed.
func TestZIPUnderTxtNameDetectedByMagic(t *testing.T) {
	data := securityZIP(t, map[string]string{
		"AndroidManifest.xml": "<manifest package=\"test.app\"/>",
		"classes.dex":         "readable code bytes",
	})
	root := testutil.TempDir(t)
	input := filepath.Join(root, "sample.txt")
	if err := os.WriteFile(input, data, 0600); err != nil {
		t.Fatal(err)
	}
	if typ, err := DetectInputType(input); err != nil || typ != InputTypeArchiveFile {
		t.Fatalf("zip under .txt name detected as %v (%v)", typ, err)
	}
	extractor := NewExtractor()
	prepared, err := extractor.PrepareInputWithOptions(context.Background(), input, PrepareOptions{SkipInvalidAPKResources: true})
	if err != nil {
		t.Fatal(err)
	}
	defer extractor.Cleanup(prepared)
	if body, err := os.ReadFile(filepath.Join(prepared, "classes.dex")); err != nil || string(body) != "readable code bytes" {
		t.Fatalf("txt-named zip was not analyzed: %q (%v)", body, err)
	}
}

// Packers plant a stripped decoy manifest at a rooted name ("/AndroidManifest.xml")
// ahead of the real entry so naive path normalization hands the canonical name
// to the decoy. The exact-name entry — the one Android's installer reads — must
// win the collision and keep its content.
func TestArchiveExactNameWinsPackerDecoyCollision(t *testing.T) {
	dest := testutil.TempDir(t)
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	decoy, real := "<manifest decoy/>", "<manifest real with-permissions/>"
	// Decoy first: central-directory order must not decide the winner.
	for _, e := range []struct{ name, body string }{
		{"/AndroidManifest.xml", decoy},
		{"AndroidManifest.xml", real},
	} {
		f, err := w.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	e, err := runSecurityZIP(t, buf.Bytes(), dest)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(dest, "AndroidManifest.xml")); err != nil || string(data) != real {
		t.Fatalf("canonical entry content lost to decoy: %q (%v)", string(data), err)
	}
	for _, f := range e.Findings {
		if strings.Contains(f.Reason, "ARCHIVE_PATH_TRAVERSAL") {
			t.Fatalf("rooted decoy reported as traversal: %+v", f)
		}
	}
}
