package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"mega-analyzer/pkg/internal/testutil"
)

func writeNativeDiscoveryFixture(t *testing.T, root, member string, data []byte) string {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(member))
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMachineCodeDiscoveryRequiresMagicRegardlessOfSuffix(t *testing.T) {
	root := testutil.TempDir(t)
	for _, tc := range []struct {
		name string
		data []byte
		want bool
	}{
		{"AndroidManifest.xml.bin", []byte{3, 0, 8, 0, 16, 0, 0, 0}, false},
		{"res/anim/abc_fade_in.xml.bin", []byte{3, 0, 8, 0, 16, 0, 0, 0}, false},
		{"res/xml/native_header.xml.bin", []byte("\x7fELF\x02\x01\x01\x00"), false},
		{"res/xml/NATIVE_HEADER.XML.BIN", []byte("MZ\x90\x00"), false},
		{"assets/opaque.bin", []byte{0x8d, 0xf1, 0x27, 0x19, 0x8b, 0x24}, false},
		{"assets/DebugProbesKt.bin", []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52}, false},
		{"assets/java-preview.bin", []byte{0xca, 0xfe, 0xba, 0xbe, 0xff, 0xff, 0, 65}, false},
		{"assets/java-future.bin", []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 81}, false},
		{"assets/truncated-fat.bin", []byte{0xca, 0xfe, 0xba, 0xbe}, false},
		{"assets/empty-fat.bin", []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0}, false},
		{"lib/not-native.so", []byte("not an ELF file"), false},
		{"assets/fake.exe", []byte("just text"), false},
		{"assets/empty.bin", nil, false},
		{"assets/elf.bin", []byte("\x7fELF\x02\x01\x01\x00"), true},
		{"assets/disguised.dat", []byte("\x7fELF\x02\x01\x01\x00"), true},
		{"assets/worker", []byte("\x7fELF\x02\x01\x01\x00"), true},
		{"assets/dos-only.bin", []byte("MZ\x90\x00"), false},
		{"assets/truncated-pe.bin", machineCodePEFixture()[:0x80], false},
		{"assets/pe.bin", machineCodePEFixture(), true},
		{"assets/pe.dat", machineCodePEFixture(), true},
		{"assets/pe", machineCodePEFixture(), true},
		{"assets/macho64.bin", []byte{0xcf, 0xfa, 0xed, 0xfe}, true},
		{"assets/macho32.bin", []byte{0xce, 0xfa, 0xed, 0xfe}, true},
		{"assets/macho64be.bin", []byte{0xfe, 0xed, 0xfa, 0xcf}, true},
		{"assets/macho32be.bin", []byte{0xfe, 0xed, 0xfa, 0xce}, true},
		{"lib/universal.dylib", []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2}, true},
		{"assets/universal.bin", []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2}, true},
		{"assets/universal-swapped.bin", []byte{0xbe, 0xba, 0xfe, 0xca, 2, 0, 0, 0}, true},
		{"assets/polyglot.zip", []byte("MZ\x90\x00"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeNativeDiscoveryFixture(t, root, tc.name, tc.data)
			if got := isNativeBinaryFile(path); got != tc.want {
				t.Errorf("automatic native discovery=%t, want %t", got, tc.want)
			}
			app := &App{opts: &CLIOptions{Target: path}}
			if got := app.shouldRunMachineCode(); got != tc.want {
				t.Errorf("standalone automatic routing=%t, want %t", got, tc.want)
			}
		})
	}
	// Explicit native mode remains a manual override for unsupported/raw blobs.
	path := writeNativeDiscoveryFixture(t, root, "assets/raw.bin", []byte{0x90, 0x90, 0xc3})
	if app := (&App{opts: &CLIOptions{Target: path, MachineCode: true}}); !app.shouldRunMachineCode() {
		t.Fatal("explicit native mode lost its manual override")
	}
}

func TestMachineCodeSidecarOmitsCompiledResourcesAndOpaqueAssets(t *testing.T) {
	root, output := testutil.TempDir(t), testutil.TempDir(t)
	for _, member := range []string{"AndroidManifest.xml.bin", "res/anim/abc_fade_in.xml.bin", "res/xml/m3_colors.xml.bin", "res/xml/dapm.xml.bin"} {
		writeNativeDiscoveryFixture(t, root, member, []byte{3, 0, 8, 0, 16, 0, 0, 0})
	}
	writeNativeDiscoveryFixture(t, root, "assets/data.bin", []byte("encrypted or arbitrary asset"))
	writeNativeDiscoveryFixture(t, root, "assets/DebugProbesKt.bin", []byte{0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52})
	app := &App{opts: &CLIOptions{}, output: NewOutputWithWriter(NoColorTheme(), false, io.Discard)}
	reports, err := app.runMachineCodeSidecar(root, output)
	if err != nil || len(reports) != 0 {
		t.Fatalf("resource-only APK generated native sidecars: %v / %+v", err, reports)
	}
	if _, err := os.Stat(filepath.Join(output, "machine_code")); !os.IsNotExist(err) {
		t.Fatalf("resource-only APK created a machine-code output directory: %v", err)
	}
	// The same collector still discovers real native code under arbitrary names.
	writeNativeDiscoveryFixture(t, root, "assets/transport.bin", nativeCoverageELF())
	writeNativeDiscoveryFixture(t, root, "assets/helper.dat", nativeCoverageELF())
	reports, err = app.runMachineCodeSidecar(root, output)
	if err != nil || len(reports) != 2 {
		t.Fatalf("renamed native images were lost: %v / %+v", err, reports)
	}
	for _, report := range reports {
		if report.Format != "elf" {
			t.Errorf("unexpected non-ELF sidecar: %+v", report)
		}
	}
}
