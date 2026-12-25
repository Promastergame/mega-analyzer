// Moved out of the monolithic web_ui.go. See doc.go for the package map.

package web

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"mega-analyzer/pkg/internal/apkloader"
)

// validateUploadedTarget rejects uploads a mode cannot consume before a scan
// job (and its workspace result folder) is created for them. It returns ""
// when the file is acceptable, otherwise a message suitable for a 400
// response. Detection is by file content, not the client-supplied name: an
// APK renamed to .bin still passes, and a video renamed to .apk only passes
// the extension fallback — the analyzer then reports the corrupt container.
//
// Only the extractor-backed modes are gated. The other modes accept raw
// blobs by design (firmware images, native binaries, scripts), so guessing
// at their formats here would reject inputs they handle fine.
func validateUploadedTarget(mode, path string) string {
	switch mode {
	case "full":
		if !isSupportedFullTarget(path) {
			return fmt.Sprintf("Unsupported file: %q is not an APK, DEX, AAB, XAPK, ZIP/JAR/IPA archive, JS/Hermes bundle or native binary. Please upload one of the supported formats listed above.", filepath.Base(path))
		}
	case "decode":
		if !isSupportedAPKTarget(path) {
			return fmt.Sprintf("Unsupported file: %q is not an APK, DEX, AAB, XAPK or JAR file. Please upload an APK/DEX/AAB/XAPK/JAR to decode.", filepath.Base(path))
		}
	case "version-diff":
		if !isSupportedAPKTarget(path) {
			return fmt.Sprintf("Unsupported file: %q is not an APK or DEX build. Please upload APK/DEX files to compare.", filepath.Base(path))
		}
	}
	return ""
}

// isSupportedAPKTarget mirrors the formats the extractor prepares: known
// magic (ZIP containers, DEX family, RPA, ICNS) or a known extension.
func isSupportedAPKTarget(path string) bool {
	typ, err := apkloader.DetectInputType(path)
	return err == nil && typ != apkloader.InputTypeUnknown
}

// bundleExtensions are routed to the JS/Hermes pipeline by the analyzer
// before the extractor ever sees the file (see isStandaloneBundle).
var bundleExtensions = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true,
	".bundle": true, ".hbc": true, ".jsbundle": true,
}

// isSupportedFullTarget additionally accepts what "full" analysis routes
// ahead of the extractor: JS/Hermes bundles and raw native binaries
// (auto-detected machine code). A .txt WSH script is accepted the same way
// the analyzer's bundle probe accepts it.
func isSupportedFullTarget(path string) bool {
	if isSupportedAPKTarget(path) {
		return true
	}
	lower := strings.ToLower(path)
	if bundleExtensions[filepath.Ext(lower)] {
		return true
	}
	if filepath.Ext(lower) == ".txt" {
		if data, err := apkloader.ReadBundleFile(context.Background(), path); err == nil && apkloader.IsWSHJScript(data) {
			return true
		}
	}
	head := readHead(path, 4096)
	if len(head) == 0 {
		return false
	}
	return apkloader.IsHermesBytecode(head) ||
		apkloader.IsJavaScriptBundle(head) ||
		hasNativeMagic(head)
}

func readHead(path string, limit int) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, limit)
	n, err := f.Read(buf)
	if n <= 0 {
		return nil
	}
	_ = err
	return buf[:n]
}

// hasNativeMagic mirrors the analyzer's machine-code auto-detection
// (HasMachineCodeMagic): ELF, PE/MZ and Mach-O signatures, including fat
// Mach-O headers whose architecture count disambiguates them from JVM
// class files (0xCAFEBABE).
func hasNativeMagic(head []byte) bool {
	if len(head) >= 4 && head[0] == 0x7F && head[1] == 'E' && head[2] == 'L' && head[3] == 'F' {
		return true
	}
	if len(head) >= 2 && head[0] == 'M' && head[1] == 'Z' {
		return true
	}
	if len(head) < 4 {
		return false
	}
	switch {
	case bytes.Equal(head[:4], []byte{0xCF, 0xFA, 0xED, 0xFE}), // Mach-O 64-bit LE
		bytes.Equal(head[:4], []byte{0xCE, 0xFA, 0xED, 0xFE}), // Mach-O 32-bit LE
		bytes.Equal(head[:4], []byte{0xFE, 0xED, 0xFA, 0xCF}), // Mach-O 64-bit BE
		bytes.Equal(head[:4], []byte{0xFE, 0xED, 0xFA, 0xCE}): // Mach-O 32-bit BE
		return true
	case bytes.Equal(head[:4], []byte{0xCA, 0xFE, 0xBA, 0xBE}): // fat Mach-O
		return len(head) >= 8 && fatMachOCount(binary.BigEndian.Uint32(head[4:8]))
	case bytes.Equal(head[:4], []byte{0xBE, 0xBA, 0xFE, 0xCA}): // reverse fat
		return len(head) >= 8 && fatMachOCount(binary.LittleEndian.Uint32(head[4:8]))
	}
	return false
}

func fatMachOCount(count uint32) bool { return count > 0 && count <= 16 }
