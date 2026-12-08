package apkid

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// dexGuardDecryptBlob embeds the dexguard_c $decrypt_method opcode shape
// (ported verbatim from APKiD's obfuscators.yara) with the wildcard bytes
// filled in like a real decrypt method body.
func dexGuardDecryptBlob() []byte {
	tokens := []string{
		"12", "01",
		"39", "01", "02", "03",
		"71", "90", "01", "00", "00", "00",
		"01", "10",
		"35", "04", "05", "06",
		"44", "07", "08", "09",
		"B7", "0A",
		"71", "91", "02", "00", "00", "00",
		"0A", "0B",
		"97", "0C", "0D", "0E",
		"D8", "00", "00", "01",
		"01", "0F",
		"28", "F2",
		"21", "80",
		"D8", "00", "00", "FE",
		"44", "10", "11", "12",
		"B7", "13",
		"21", "14",
		"D8", "15", "16", "17",
		"44", "18", "19", "1A",
		"B7", "1B",
	}
	blob := []byte("dex\n035\x00")
	for _, tok := range tokens {
		v, err := strconv.ParseUint(tok, 16, 8)
		if err != nil {
			panic(err)
		}
		blob = append(blob, byte(v))
	}
	return blob
}

func TestScan_DetectsDexGuardDecryptMethod(t *testing.T) {
	apk := writeFakeAPK(t, map[string][]byte{
		"classes.dex": dexGuardDecryptBlob(),
	})
	rep, err := Scan(apk)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	mustHaveID(t, rep, "obfuscator.dexguard")
}

func TestScan_DetectsDexGuardRuntimeClasses(t *testing.T) {
	apk := writeFakeAPK(t, map[string][]byte{
		"classes.dex": []byte("dex\n035\x00Ldexguard/util/TamperDetection;\x00"),
	})
	rep, err := Scan(apk)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	mustHaveID(t, rep, "obfuscator.dexguard")
}

func TestScan_DetectsDexGuardReservedClassNames(t *testing.T) {
	// dexguard_b: Lo/aux; / Lo/con; — Windows-reserved names under Lo/ are a
	// DexGuard marker; other obfuscators use them but not from Lo/.
	apk := writeFakeAPK(t, map[string][]byte{
		"classes.dex": []byte("dex\n035\x00\x00\x07Lo/aux;\x00\x00\x07Lo/Con;\x00"),
	})
	rep, err := Scan(apk)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	mustHaveID(t, rep, "obfuscator.dexguard")
}

func TestScan_DetectsDexGuardStringEncryptionHeuristic(t *testing.T) {
	// The real-world combination: fill-array-data width-2 payload + xor
	// decode loop + AES/CBC/PKCS5Padding — the string-encryption chain that
	// stays visible after DexGuard strips its runtime classes.
	blob := bytes.Join([][]byte{
		[]byte("dex\n035\x00"),
		[]byte("\x00\x03\x02\x2c\x00"), // fill-array-data payload, width 2, 44 elements
		[]byte("\xB7\x12"),             // xor-int/2addr
		[]byte("AES/CBC/PKCS5Padding"),
	}, nil)
	apk := writeFakeAPK(t, map[string][]byte{
		"classes.dex": blob,
	})
	rep, err := Scan(apk)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	mustHaveID(t, rep, "obfuscator.dexguard_strcrypt")
}

func TestScan_CleanDexDoesNotFireDexGuardRules(t *testing.T) {
	blob := bytes.Join([][]byte{
		[]byte("dex\n035\x00"),
		[]byte("Lcom/example/MainActivity;\x00hello world\x00"),
		// single xor opcode alone must not fire the AllOf heuristic
		[]byte("\xB7\x12"),
	}, nil)
	apk := writeFakeAPK(t, map[string][]byte{
		"classes.dex": blob,
	})
	rep, err := Scan(apk)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, m := range rep.Matches {
		if strings.HasPrefix(m.ID, "obfuscator.dexguard") {
			t.Fatalf("clean dex fired %q; matches: %+v", m.ID, rep.Matches)
		}
	}
}

func TestCompileHexPatternWildcardsAndValidation(t *testing.T) {
	fixed, wild := compileHexPattern("12 01 39 ?? ?? ?? B7")
	if len(fixed) != 7 || len(wild) != 7 {
		t.Fatalf("unexpected pattern shape: %v / %v", fixed, wild)
	}
	if fixed[0] != 0x12 || fixed[2] != 0x39 || fixed[6] != 0xB7 {
		t.Fatalf("fixed bytes wrong: %v", fixed)
	}
	for _, i := range []int{3, 4, 5} {
		if !wild[i] {
			t.Fatalf("byte %d should be a wildcard", i)
		}
	}
	if _, w := compileHexPattern("?? ?? ??"); len(w) != 0 {
		t.Fatalf("all-wildcard pattern must compile to nil, got %v", w)
	}
}

func TestFindHexPatternAnchoredScan(t *testing.T) {
	fixed, wild := compileHexPattern("39 ?? ?? B7")
	data := []byte{0x00, 0x39, 0xAA, 0xBB, 0xB7, 0x00}
	if off := findHexPattern(data, fixed, wild); off != 1 {
		t.Fatalf("expected match at 1, got %d", off)
	}
	if off := findHexPattern([]byte{0x01, 0x02}, fixed, wild); off != -1 {
		t.Fatalf("unexpected match at %d", off)
	}
}

// writeFakeAPKStored is like writeFakeAPK but stores one member uncompressed,
// so its bytes survive verbatim into the archive — required for rules that
// match raw zip bytes (packer.dexguard, is_apk scope).
func writeFakeAPKStored(t *testing.T, name string, payload []byte) string {
	t.Helper()
	dir := t.TempDir()
	apk := filepath.Join(dir, "fake.apk")
	f, err := os.Create(apk)
	if err != nil {
		t.Fatalf("create apk: %v", err)
	}
	zw := zip.NewWriter(f)
	entry, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
	if err != nil {
		t.Fatalf("zip create header: %v", err)
	}
	if _, err := entry.Write(payload); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("file close: %v", err)
	}
	return apk
}

func TestScan_DetectsDexGuardPackerOnRawAPK(t *testing.T) {
	// dexguard_packer $enc_class shape planted inside a stored blob, like an
	// obfuscated asset name inside the raw archive bytes.
	payload := bytes.Join([][]byte{
		bytes.Repeat([]byte{0x77}, 8),
		[]byte("\x00ab/cd/ObfName-\x00"),
	}, nil)
	apk := writeFakeAPKStored(t, "assets/pTRqQtzfQcD", payload)
	rep, err := Scan(apk)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	mustHaveID(t, rep, "packer.dexguard")
	if _, ok := rep.Categories[CategoryPacker]; !ok {
		t.Fatalf("packer category missing; categories: %v", rep.Categories)
	}
}

func TestScan_DoesNotInferAntiVMFromUnrelatedPoolStrings(t *testing.T) {
	// Pool-shaped strings: length prefix + name + NUL, per the upstream
	// anti-vm.yara byte patterns.
	blob := bytes.Join([][]byte{
		[]byte("dex\n035\x00"),
		[]byte("\x00\x12Landroid/os/Build;\x00"),
		[]byte("\x00\x0BFINGERPRINT\x00"),
		[]byte("\x00\x0CMANUFACTURER\x00"),
		[]byte("\x00\x07unknown\x00"),
	}, nil)
	apk := writeFakeAPK(t, map[string][]byte{"classes.dex": blob})
	rep, err := Scan(apk)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, match := range rep.Matches {
		if isBuildProbeRule(match.ID) {
			t.Fatalf("unrelated string-pool entries became an emulator check: %+v", match)
		}
	}
}

func TestScan_AntiVMRequiresEmulatorMarker(t *testing.T) {
	// Build class + FINGERPRINT without any known emulator fingerprint must
	// not fire: reading the field alone is normal app behavior.
	blob := bytes.Join([][]byte{
		[]byte("dex\n035\x00"),
		[]byte("\x00\x12Landroid/os/Build;\x00"),
		[]byte("\x00\x0BFINGERPRINT\x00"),
	}, nil)
	apk := writeFakeAPK(t, map[string][]byte{"classes.dex": blob})
	rep, err := Scan(apk)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, m := range rep.Matches {
		if strings.HasPrefix(m.ID, "anti_vm.") {
			t.Fatalf("anti-vm fired without an emulator marker: %q", m.ID)
		}
	}
}
