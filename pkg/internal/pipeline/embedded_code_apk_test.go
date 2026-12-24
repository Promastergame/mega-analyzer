package pipeline

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
)

type embeddedTestZIPEntry struct {
	name   string
	data   []byte
	mode   os.FileMode
	method uint16
}

func embeddedTestZIP(t *testing.T, extra ...embeddedTestZIPEntry) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	entries := append([]embeddedTestZIPEntry{{name: "classes.dex", data: embeddedTestDEX()}, {name: "AndroidManifest.xml", data: []byte(`<manifest package="safe.test"/>`)}}, extra...)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: entry.method}
		if entry.mode != 0 {
			header.SetMode(entry.mode)
		}
		file, err := writer.CreateHeader(header)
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
	return output.Bytes()
}

func TestEmbeddedAPKVerifiesCodeAndNativeEntries(t *testing.T) {
	image := embeddedTestELF()
	content, err := readEmbeddedAPK(embeddedTestZIP(t,
		embeddedTestZIPEntry{name: "assets/data", data: []byte("literal asset")},
		embeddedTestZIPEntry{name: "lib/arm64-v8a/libordinary.so", data: image}))
	if err != nil || len(content.dex) != 1 || len(content.native) != 1 || !bytes.Equal(content.native[0].data, image) || string(content.assets["assets/data"]) != "literal asset" {
		t.Fatalf("APK code/native inventory failed: %+v / %v", content, err)
	}
}

func TestEmbeddedAPKAssetAllowsLargeExpandedContainer(t *testing.T) {
	// A nested base.apk can be compact on disk while expanding past the
	// ordinary 64 MiB embedded-image budget (for example, dozens of DEX and
	// resource entries).  Complete APK assets use the larger bounded container
	// budget, while readEmbeddedAPK remains intentionally strict for a single
	// recovered image.
	extra := make([]embeddedTestZIPEntry, 70+65)
	for i := 0; i < 70; i++ {
		extra[i] = embeddedTestZIPEntry{name: fmt.Sprintf("assets/pad-%03d.bin", i), data: make([]byte, 1<<20), method: zip.Deflate}
	}
	for i := 0; i < 65; i++ {
		name := fmt.Sprintf("classes%d.dex", i+2)
		extra[70+i] = embeddedTestZIPEntry{name: name, data: embeddedTestDEX(), method: zip.Deflate}
	}
	data := embeddedTestZIP(t, extra...)
	if _, err := readEmbeddedAPK(data); err == nil || !strings.Contains(err.Error(), "expansion budget") {
		t.Fatalf("strict embedded image budget unexpectedly accepted large APK: %v", err)
	}
	content, err := readEmbeddedAPKAsset(data)
	if err != nil || len(content.dex) != 66 || len(content.assets) != 70 {
		t.Fatalf("large nested APK asset was not recovered: assets=%d err=%v", len(content.assets), err)
	}
	payloads, issues := discoverEmbeddedAssetCode(map[string][]byte{"assets/base.apk": data})
	if len(payloads) != 1 || payloads[0].kind != "apk" || len(issues) != 0 {
		t.Fatalf("large nested APK asset was not admitted by asset discovery: payloads=%+v issues=%+v", payloads, issues)
	}
}

func TestEmbeddedAPKRejectsTraversalSymlinksAndDuplicates(t *testing.T) {
	// Entries are only ever read into memory here, so a malformed or
	// traversal-looking entry name in an attacker-controlled archive is
	// SKIPPED, not fatal — one mangled entry must not kill the whole
	// payload scan (observed on an offline-recovered second stage).
	for _, name := range []string{"../outside", "assets/../../outside", "assets/..", `/absolute`, `C:\outside`, `assets\..\outside`, "assets/./duplicate", "classes.dex"} {
		content, err := readEmbeddedAPK(embeddedTestZIP(t, embeddedTestZIPEntry{name: name, data: []byte("bad")}))
		if err != nil {
			t.Errorf("unsafe/ambiguous ZIP entry %q aborted the scan: %v", name, err)
			continue
		}
		if len(content.assets) != 0 || len(content.dex) != 1 {
			t.Errorf("unsafe ZIP entry %q was ingested (assets=%v, dex=%d) or the valid DEX was lost", name, content.assets, len(content.dex))
		}
	}
	content, err := readEmbeddedAPK(embeddedTestZIP(t, embeddedTestZIPEntry{name: "assets/link", data: []byte("outside"), mode: os.ModeSymlink | 0777}))
	if err != nil {
		t.Fatalf("symlink ZIP entry aborted the scan: %v", err)
	}
	if len(content.assets) != 0 {
		t.Fatalf("symlink ZIP entry was ingested: %v", content.assets)
	}
}

func TestEmbeddedAPKRejectsCRCAndExpansionBudgets(t *testing.T) {
	data := embeddedTestZIP(t)
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	offset, err := archive.File[0].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	data[int(offset)+128] ^= 1
	// A corrupt entry is skipped, not fatal (the observed dropper container
	// carried 1063 valid entries beside it). classes.dex was the corrupted
	// entry here, so the container is rejected afterwards for missing code.
	if _, err := readEmbeddedAPK(data); err == nil || !strings.Contains(err.Error(), "not an APK") {
		t.Fatalf("corrupt ZIP entry neither skipped nor reported: %v", err)
	}
	data = embeddedTestZIP(t, embeddedTestZIPEntry{name: "assets/bomb", data: make([]byte, embeddedCodeMaxBytes+1), method: zip.Deflate})
	if _, err := readEmbeddedAPK(data); err == nil || !strings.Contains(err.Error(), "expansion budget") {
		t.Fatalf("oversized deflate entry accepted: %v", err)
	}
	entries := make([]embeddedTestZIPEntry, 1023)
	for i := range entries {
		entries[i].name = "ignored"
	}
	if _, err := readEmbeddedAPK(embeddedTestZIP(t, entries...)); err == nil || !strings.Contains(err.Error(), "entry budget") {
		t.Fatalf("ZIP entry budget ignored: %v", err)
	}
}
