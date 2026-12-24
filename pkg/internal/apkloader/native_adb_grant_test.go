package apkloader

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

const nativeADBTestCommand = "shell:pm grant %s android.permission.WRITE_SECURE_SETTINGS"
const nativeADBTestPairing = "adb pairing_auth aes-128-gcm key"

func nativeADBTestScan(t *testing.T, data []byte) *NativeScanReport {
	t.Helper()
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	report := &NativeScanReport{}
	scanNativeADBGrant(report, f, data)
	return report
}

func TestNativeADBSecureSettingsGrantTarget(t *testing.T) {
	for _, tc := range []struct {
		command, target string
	}{
		{nativeADBTestCommand, "%s"},
		{"shell:pm grant %1$s android.permission.WRITE_SECURE_SETTINGS", "%1$s"},
		{"pm grant com.example.app android.permission.WRITE_SECURE_SETTINGS", "com.example.app"},
		{"/system/bin/pm grant --user current com.example.app android.permission.WRITE_SECURE_SETTINGS", "com.example.app"},
		{"shell:/system/bin/pm grant --user 10 com.example.App_2 android.permission.WRITE_SECURE_SETTINGS", "com.example.App_2"},
		{"pm grant --user all %s android.permission.WRITE_SECURE_SETTINGS", "%s"},
		{"pm\tgrant --user 0 %s android.permission.WRITE_SECURE_SETTINGS", "%s"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			target, ok := NativeADBSecureSettingsGrantTarget(tc.command)
			if !ok || target != tc.target {
				t.Fatalf("command target not recognized: %q, %t", target, ok)
			}
		})
	}
	for _, command := range []string{
		"", "android.permission.WRITE_SECURE_SETTINGS", "pm grant", "pm grant com.example.app",
		"example pm grant com.example.app android.permission.WRITE_SECURE_SETTINGS",
		"pm revoke com.example.app android.permission.WRITE_SECURE_SETTINGS",
		"pm grant com.example.app android.permission.WRITE_SETTINGS",
		"pm grant com.example.app android.permission.WRITE_SECURE_SETTINGS.extra",
		"pm grant com.example.app android.permission.WRITE_SECURE_SETTINGS;id",
		"pm grant com.example.app android.permission.WRITE_SECURE_SETTINGS && id",
		"pm grant --user nope com.example.app android.permission.WRITE_SECURE_SETTINGS",
		"pm grant --user -1 com.example.app android.permission.WRITE_SECURE_SETTINGS",
		"pm grant --user com.example.app android.permission.WRITE_SECURE_SETTINGS",
		"pm grant --user 0 --user 1 com.example.app android.permission.WRITE_SECURE_SETTINGS",
		"pm grant --user=current com.example.app android.permission.WRITE_SECURE_SETTINGS",
		"pm grant app android.permission.WRITE_SECURE_SETTINGS",
		"pm grant . android.permission.WRITE_SECURE_SETTINGS",
		"pm grant com..example android.permission.WRITE_SECURE_SETTINGS",
		"pm grant .com.example android.permission.WRITE_SECURE_SETTINGS",
		"pm grant com.example. android.permission.WRITE_SECURE_SETTINGS",
		"pm grant com.123 android.permission.WRITE_SECURE_SETTINGS",
		"pm grant 123.example android.permission.WRITE_SECURE_SETTINGS",
		"pm grant com._example android.permission.WRITE_SECURE_SETTINGS",
		"pm grant com.example;id android.permission.WRITE_SECURE_SETTINGS",
		"pm grant 'com.example.app' android.permission.WRITE_SECURE_SETTINGS",
		"pm grant $(id) android.permission.WRITE_SECURE_SETTINGS",
		"pm grant %02s android.permission.WRITE_SECURE_SETTINGS",
		"pm grant com.example.app android.permission.WRITE_SECURE_SETTINGS\x00suffix",
		"pm grant com.example.app android.permission.WRITE_SECURE_SETTINGS\n",
		"pm\rgrant com.example.app android.permission.WRITE_SECURE_SETTINGS",
		"pm grant com.example.app android.permission.WRITE_SECURE_SETTINGS\x7f",
		"pm\u00a0grant com.example.app android.permission.WRITE_SECURE_SETTINGS",
	} {
		t.Run(command, func(t *testing.T) {
			if target, ok := NativeADBSecureSettingsGrantTarget(command); ok || target != "" {
				t.Fatalf("malformed/unrelated command recognized: %q, %t", target, ok)
			}
		})
	}
}

func TestNativeADBGrantProtocolAndCommandRetainOriginalEvidence(t *testing.T) {
	for _, class := range []elf.Class{elf.ELFCLASS32, elf.ELFCLASS64} {
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			t.Run(fmt.Sprintf("%s/%s", class, order), func(t *testing.T) {
				data := nativeRATTestELF(class, order, "\x00"+nativeADBTestPairing+"\x00"+nativeADBTestCommand+"\x00")
				original := append([]byte(nil), data...)
				report, recognized := AnalyzeNativeGo(data)
				items := nativeAuditFindings(report, "wireless_adb_secure_settings_grant")
				if !recognized || len(items) != 1 || items[0].Assessment != "inventory" || items[0].Severity != "info" || len(items[0].ContextReferences) != 2 {
					t.Fatalf("native witnesses should await APK correlation: %+v", report)
				}
				for _, ref := range items[0].ContextReferences {
					if !ref.CompleteCString || ref.Section != ".rodata" || ref.Kind != "wireless_adb_grant" ||
						!bytes.Equal(data[ref.Offset:ref.Offset+uint64(len(ref.Value))], []byte(ref.Value)) || data[ref.Offset+uint64(len(ref.Value))] != 0 ||
						!strings.Contains(items[0].Evidence, fmt.Sprintf("file_offset=0x%x", ref.Offset)) {
						t.Fatalf("reference lost source bytes/location: %+v", ref)
					}
				}
				if !bytes.Equal(data, original) {
					t.Fatal("scan modified original ELF bytes")
				}
			})
		}
	}
}

func TestNativeADBGrantRequiresDefinedPairingFunctionOrProtocol(t *testing.T) {
	for _, class := range []elf.Class{elf.ELFCLASS32, elf.ELFCLASS64} {
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			for _, name := range []string{"adb_pair_run_on_fd", "adb_pair_shell_grant"} {
				t.Run(fmt.Sprintf("%s/%s/%s", class, order, name), func(t *testing.T) {
					data := nativeRATTestELF(class, order, "\x00"+nativeADBTestCommand+"\x00", nativeRATTestSymbol{name, false})
					items := nativeAuditFindings(nativeADBTestScan(t, data), "wireless_adb_secure_settings_grant")
					if len(items) != 1 || len(items[0].ContextReferences) != 2 {
						t.Fatalf("defined ADB function not correlated: %+v", items)
					}
					ref := items[0].ContextReferences[1]
					if ref.Section != ".dynstr" || ref.Value != name || !bytes.Equal(data[ref.Offset:ref.Offset+uint64(len(name))], []byte(name)) {
						t.Fatalf("function witness is not the actual dynamic name: %+v", ref)
					}
				})
			}
		}
	}
}

func TestNativeADBGrantRejectsPartialAndUnrelatedStrings(t *testing.T) {
	for _, tc := range []struct {
		name, literals string
		syms           []nativeRATTestSymbol
	}{
		{"no-pairing", "\x00" + nativeADBTestCommand + "\x00", nil},
		{"no-command", "\x00" + nativeADBTestPairing + "\x00", []nativeRATTestSymbol{{"adb_pair_shell_grant", false}}},
		{"unrelated-permission", "\x00" + nativeADBTestPairing + "\x00shell:pm grant %s android.permission.WRITE_SETTINGS\x00", nil},
		{"bare-permission", "\x00" + nativeADBTestPairing + "\x00android.permission.WRITE_SECURE_SETTINGS\x00", nil},
		{"pairing-suffix", "\x00" + nativeADBTestPairing + " extra\x00" + nativeADBTestCommand + "\x00", nil},
		{"pairing-prefix", "\x00unrelated " + nativeADBTestPairing + "\x00" + nativeADBTestCommand + "\x00", nil},
		{"unterminated-pairing", "\x00" + nativeADBTestCommand + "\x00" + nativeADBTestPairing, nil},
		{"unterminated-command", "\x00" + nativeADBTestPairing + "\x00" + nativeADBTestCommand, nil},
		{"command-in-documentation", "\x00" + nativeADBTestPairing + "\x00Example: " + nativeADBTestCommand + "\x00", nil},
		{"permission-suffix", "\x00" + nativeADBTestPairing + "\x00" + nativeADBTestCommand + ".extra\x00", nil},
		{"import-only-functions", "\x00" + nativeADBTestCommand + "\x00", []nativeRATTestSymbol{{"adb_pair_run_on_fd", true}, {"adb_pair_shell_grant", true}}},
		{"similar-function", "\x00" + nativeADBTestCommand + "\x00", []nativeRATTestSymbol{{"adb_pair_shell_grant_helper", false}}},
		{"unlinked-function-literals", "\x00adb_pair_run_on_fd\x00adb_pair_shell_grant\x00" + nativeADBTestCommand + "\x00", nil},
		{"binary-prefix-pairing", "\x00\x01" + nativeADBTestPairing + "\x00" + nativeADBTestCommand + "\x00", nil},
		{"binary-prefix-command", "\x00" + nativeADBTestPairing + "\x00\x01" + nativeADBTestCommand + "\x00", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := nativeRATTestELF(elf.ELFCLASS64, binary.LittleEndian, tc.literals, tc.syms...)
			if items := nativeAuditFindings(nativeADBTestScan(t, data), "wireless_adb_secure_settings_grant"); len(items) != 0 {
				t.Fatalf("incomplete/unrelated evidence became an ADB grant witness: %+v", items)
			}
		})
	}
}

func TestNativeADBGrantRejectsMetadataAndLooseDynamicNames(t *testing.T) {
	for _, role := range []string{"nonallocated-data", "fake-dynstr", "nonexecutable-function", "function-as-object", "local-function", "out-of-range-function"} {
		t.Run(role, func(t *testing.T) {
			data := nativeRATTestELF(elf.ELFCLASS64, binary.LittleEndian, "\x00"+nativeADBTestCommand+"\x00", nativeRATTestSymbol{"adb_pair_shell_grant", false})
			shoff := binary.LittleEndian.Uint64(data[40:])
			switch role {
			case "nonallocated-data":
				binary.LittleEndian.PutUint64(data[shoff+2*64+8:], 0)
			case "fake-dynstr":
				binary.LittleEndian.PutUint32(data[shoff+4*64+4:], uint32(elf.SHT_PROGBITS))
			case "nonexecutable-function":
				binary.LittleEndian.PutUint64(data[shoff+64+8:], uint64(elf.SHF_ALLOC))
			case "function-as-object":
				symoff := binary.LittleEndian.Uint64(data[shoff+4*64+24:])
				data[symoff+24+4] = byte(elf.STB_GLOBAL)<<4 | byte(elf.STT_OBJECT)
			case "local-function":
				symoff := binary.LittleEndian.Uint64(data[shoff+4*64+24:])
				data[symoff+24+4] = byte(elf.STB_LOCAL)<<4 | byte(elf.STT_FUNC)
			case "out-of-range-function":
				symoff := binary.LittleEndian.Uint64(data[shoff+4*64+24:])
				binary.LittleEndian.PutUint64(data[symoff+24+8:], 0x500000)
			}
			if items := nativeAuditFindings(nativeADBTestScan(t, data), "wireless_adb_secure_settings_grant"); len(items) != 0 {
				t.Fatalf("metadata/name reference became a function witness: %+v", items)
			}
		})
	}
}

func TestNativeADBGrantBoundsEvidenceAndRejectsTruncatedRanges(t *testing.T) {
	literals := "\x00" + nativeADBTestPairing + "\x00"
	for i := 0; i < 10; i++ {
		literals += fmt.Sprintf("shell:pm grant com.example.app%d android.permission.WRITE_SECURE_SETTINGS\x00", i)
	}
	data := nativeRATTestELF(elf.ELFCLASS64, binary.LittleEndian, literals, nativeRATTestSymbol{"adb_pair_run_on_fd", false}, nativeRATTestSymbol{"adb_pair_shell_grant", false})
	items := nativeAuditFindings(nativeADBTestScan(t, data), "wireless_adb_secure_settings_grant")
	if len(items) != 1 || len(items[0].ContextReferences) != 7 {
		t.Fatalf("expected bounded command/pairing/function evidence: %+v", items)
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Sections[2].Size = uint64(len(data))
	report := &NativeScanReport{}
	scanNativeADBGrant(report, f, data)
	if nativeReportHasID(report, "wireless_adb_secure_settings_grant") {
		t.Fatal("out-of-file data section was scanned")
	}
}
