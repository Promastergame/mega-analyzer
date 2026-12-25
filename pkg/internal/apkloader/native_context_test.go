package apkloader

import (
	"archive/zip"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func TestNativeContextRetainsFullStringsAndSections(t *testing.T) {
	const symbol = "Java_com_example_MetaMask_utils_RealityTransport_nativeConnect"
	const build = `C:\Users\lenov\.cargo\registry\src\index\jni-0.21.1\src\wrapper\jnienv.rs:124`
	const api = "android/telephony/TelephonyManager$UssdResponseCallback"
	const json = `{"task_id":"pending","upload":"contacts"}`
	const protocol = "transport::reality::client vless x25519"
	data := nativeELFFixture([]byte("\x00"+symbol+"\x00"), []byte("\x00neighbor before\x00"+build+"\x00"+api+"\x00"+json+"\x00"+protocol+"\x00metamask.io\x00"))
	refs, limited := NativeContextReferences(data)
	if limited {
		t.Fatal("small targeted fixture unexpectedly hit limit")
	}
	want := map[string]string{"build_source_paths": build, "android_api_reference": api, "json_protocol_keys": json, "proxy_tunnel": protocol, "key_exchange_reference": protocol, "jni_namespace": symbol}
	for kind, value := range want {
		found := false
		for _, ref := range refs {
			if ref.Kind == kind && ref.Value == value {
				found = true
				if !bytes.Equal(data[ref.Offset:ref.Offset+uint64(len(value))], []byte(value)) || data[ref.Offset+uint64(len(value))] != 0 || !strings.Contains(ref.Context, value) {
					t.Fatalf("full original string/offset lost: %+v", ref)
				}
				if kind == "jni_namespace" && (ref.Section != ".dynstr" || ref.JNIClass != "") {
					t.Fatalf("dynstr bytes without a defined symbol became an export: %+v", ref)
				}
			}
		}
		if !found {
			t.Fatalf("missing %s full string in %+v", kind, refs)
		}
	}
	report, _ := AnalyzeNativeGo(data)
	if !nativeReportHasID(report, "proxy_tunnel") || !nativeReportHasID(report, "build_source_paths") {
		t.Fatalf("targeted references did not reach native scanner: %+v", report.Findings)
	}
}

func TestNativeJNIRequiresDefinedDynamicExportAndDecodesEscapes(t *testing.T) {
	const symbol = "Java_com_example_MetaMask_utils_RealityTransport_nativeConnect"
	for _, defined := range []bool{false, true} {
		refs, _ := NativeContextReferences(nativeFDExecutionELF([]string{symbol}, defined))
		found := false
		for _, ref := range refs {
			if ref.Kind == "jni_namespace" {
				found = true
				if (ref.JNIClass == "com.example.MetaMask.utils.RealityTransport") != defined {
					t.Fatalf("defined=%t: incorrect export class: %+v", defined, ref)
				}
			}
		}
		if !found {
			t.Fatal("JNI namespace string disappeared")
		}
	}
	for symbol, want := range map[string]string{
		"Java_com_example_some_1package_Native_1Class_native_1call__Ljava_lang_String_2": "com.example.some_package.Native_Class",
		"Java_io_metamask_Native_nativeConnect":                                          "io.metamask.Native",
		"Java_missing":                                                                   "", "not_Java_com_example_Class_call": "",
	} {
		if got := NativeJNIClass(symbol); got != want {
			t.Fatalf("%s: got %q, want %q", symbol, got, want)
		}
	}
}

func TestNativeContextRejectsUnterminatedAndUnrelatedStrings(t *testing.T) {
	for _, value := range []string{"a surreal realityfiction book\x00", "x25519\x00", "ordinary upload progress\x00", "vless unterminated"} {
		refs, _ := NativeContextReferences(nativeELFFixture(nil, []byte(value)))
		for _, ref := range refs {
			if ref.Kind == "proxy_tunnel" || ref.Kind == "json_protocol_keys" {
				t.Fatalf("unrelated or unterminated string classified: %+v", ref)
			}
		}
	}
	oversized := strings.Repeat("a", 65536) + "/home/builder/src.rs\x00"
	refs, limited := NativeContextReferences(nativeELFFixture(nil, []byte(oversized)))
	if !limited || len(refs) != 0 {
		t.Fatalf("oversized string must be omitted with coverage limitation: limited=%t, refs=%d", limited, len(refs))
	}
}

func TestNativeJNIUnicodeAndDefaultPackage(t *testing.T) {
	for symbol, want := range map[string]string{
		"Java_com_example__0d801_0dc00Class_call": "com.example.\U00010400Class",
		"Java_com_example__0d801Class_call":       "",
		"Java_Class_call":                         "Class",
	} {
		if got := NativeJNIClass(symbol); got != want {
			t.Fatalf("%s: got %q want %q", symbol, got, want)
		}
	}
}

func TestNativeContextJNIExportAllocationAndCallableGuards(t *testing.T) {
	const symbol = "Java_com_example_Native_call"
	data := nativeFDExecutionELF([]string{symbol}, true)
	for _, tc := range []struct {
		name   string
		mutate func(*elf.File)
	}{
		{"compressed symbols", func(f *elf.File) { f.Sections[2].Flags |= elf.SHF_COMPRESSED }},
		{"compressed linked strings", func(f *elf.File) { f.Sections[1].Flags |= elf.SHF_COMPRESSED }},
		{"oversized symbol table", func(f *elf.File) { f.Sections[2].Size = 16 * 65537 }},
		{"oversized linked strings", func(f *elf.File) { f.Sections[1].Size = 8<<20 + 1 }},
		{"invalid linked strings", func(f *elf.File) { f.Sections[2].Link = 65535 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := elf.NewFile(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			tc.mutate(f)
			if exports, limited := nativeContextJNIExports(f, data); !limited || len(exports) != 0 {
				t.Fatalf("unbounded/compressed table was read: limited=%t exports=%v", limited, exports)
			}
		})
	}
	for _, tc := range []struct {
		name             string
		kind, visibility byte
	}{
		{"object", byte(elf.STT_OBJECT), byte(elf.STV_DEFAULT)},
		{"hidden function", byte(elf.STT_FUNC), byte(elf.STV_HIDDEN)},
		{"internal function", byte(elf.STT_FUNC), byte(elf.STV_INTERNAL)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := bytes.Clone(data)
			sections := binary.LittleEndian.Uint32(changed[32:])
			symbols := binary.LittleEndian.Uint32(changed[sections+2*40+16:])
			changed[symbols+16+12] = byte(elf.STB_GLOBAL)<<4 | tc.kind
			changed[symbols+16+13] = tc.visibility
			refs, _ := NativeContextReferences(changed)
			for _, ref := range refs {
				if ref.JNIClass != "" {
					t.Fatalf("nonexported/noncallable symbol attributed as JNI export: %+v", ref)
				}
			}
		})
	}
}

func TestNativeContextPreservesPrintableSuffixWithUnknownStart(t *testing.T) {
	data := nativeELFFixture(nil, []byte("\xffvless\x00"))
	refs, _ := NativeContextReferences(data)
	if len(refs) != 1 || refs[0].Value != "vless" || refs[0].Kind != "proxy_tunnel" || refs[0].CompleteCString {
		t.Fatalf("printable suffix was lost or misrepresented as a full string: %+v", refs)
	}
	if !bytes.Equal(data[refs[0].Offset:refs[0].Offset+5], []byte("vless")) {
		t.Fatal("suffix offset does not refer to original bytes")
	}
}

func TestNativeContextPrivateAPK(t *testing.T) {
	path := os.Getenv("MEGA_NATIVE_CONTEXT_APK")
	if path == "" {
		t.Skip("set MEGA_NATIVE_CONTEXT_APK for the optional offline APK regression")
	}
	reader, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var libraries int
	for _, file := range reader.File {
		if !strings.HasSuffix(file.Name, "/libreality_transport.so") {
			continue
		}
		stream, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(stream, 64<<20))
		stream.Close()
		if err != nil {
			t.Fatal(err)
		}
		refs, limited := NativeContextReferences(data)
		var exports, build, proxy, keyExchangePreview bool
		var longPreviews, rawBytes, maxRaw int
		var buildPaths []string
		for _, ref := range refs {
			if len(ref.Value) > maxRaw {
				maxRaw = len(ref.Value)
			}
			exports = exports || ref.Kind == "jni_namespace" && ref.JNIClass == "com.example.MetaMask.utils.RealityTransport"
			build = build || ref.Kind == "build_source_paths" && strings.Contains(ref.Value, `C:\Users\lenov\`)
			proxy = proxy || ref.Kind == "proxy_tunnel"
			if ref.Kind == "key_exchange_reference" {
				for _, preview := range ref.Previews {
					keyExchangePreview = keyExchangePreview || strings.Contains(preview.Value, "x25519")
				}
			}
			if ref.Kind == "build_source_paths" {
				buildPaths = append(buildPaths, ref.Value)
			}
			if len(ref.Previews) > 0 {
				longPreviews++
				rawBytes += len(ref.Value)
				if !bytes.Equal(data[ref.Offset:ref.Offset+uint64(len(ref.Value))], []byte(ref.Value)) {
					t.Fatal("long literal lost raw bytes")
				}
				for _, preview := range ref.Previews {
					if !bytes.Equal(data[preview.Offset:preview.Offset+uint64(len(preview.Value))], []byte(preview.Value)) {
						t.Fatal("preview shifted from original bytes")
					}
				}
			}
		}
		if !exports || !build || !proxy || !keyExchangePreview {
			t.Fatalf("%s: exports=%t build=%t proxy=%t keyExchangePreview=%t limited=%t references=%d", file.Name, exports, build, proxy, keyExchangePreview, limited, len(refs))
		}
		libraries++
		for index, want := range []string{`src\vless.rs`, `src\lib.rs`, `src\reality.rs`} {
			if len(buildPaths) <= index || buildPaths[index] != want {
				t.Fatalf("local project source displaced by dependency/compiler paths: %q", buildPaths)
			}
		}
		t.Logf("prioritized project sources=%q; long literal references=%d retained raw bytes=%d max_raw_bytes=%d", buildPaths[:3], longPreviews, rawBytes, maxRaw)
		t.Logf("%s: complete JNI export, build/source and tunnel references recovered (%d targeted strings, coverage limited=%t)", file.Name, len(refs), limited)
	}
	if libraries == 0 {
		t.Skip("APK has no libreality_transport.so")
	}
}

func TestNativeContextLongRustLiteralUsesAllMatchPreviews(t *testing.T) {
	value := strings.Repeat("prefix", 60) + "vless transport error" + strings.Repeat(" unrelated ", 40) + "vmess protocol" + strings.Repeat("suffix", 60)
	data := nativeELFFixture(nil, []byte(value+"\x00"))
	refs, limited := NativeContextReferences(data)
	if limited || len(refs) != 1 || refs[0].Value != value || len(refs[0].Previews) != 2 {
		t.Fatalf("raw literal or separate match windows lost: limited=%t refs=%+v", limited, refs)
	}
	for index, marker := range []string{"vless", "vmess"} {
		preview := refs[0].Previews[index]
		if len(preview.Value) > len(marker)+64 || !strings.Contains(preview.Value, marker) ||
			!bytes.Equal(data[preview.Offset:preview.Offset+uint64(len(preview.Value))], []byte(preview.Value)) {
			t.Fatalf("preview is unbounded or shifted: %+v", preview)
		}
	}
	report, _ := AnalyzeNativeGo(data)
	for _, item := range report.Findings {
		if item.ID == "proxy_tunnel" {
			if len(item.ContextReferences) != 1 || item.ContextReferences[0].Value != value || strings.Contains(item.Evidence, value) ||
				!strings.Contains(item.Evidence, "preview=±32 bytes") || !strings.Contains(item.Evidence, "vless") || !strings.Contains(item.Evidence, "vmess") {
				t.Fatalf("raw value duplicated into display or other match lost: %+v", item)
			}
			return
		}
	}
	t.Fatal("proxy context finding absent")
}

func TestNativeContextBuildPriorityPrecedesStringCap(t *testing.T) {
	var raw strings.Builder
	for n := 0; n < 20; n++ {
		fmt.Fprintf(&raw, "/rustc/revision/library/std/src/rustc%d.rs\x00", n)
	}
	for n := 0; n < 20; n++ {
		fmt.Fprintf(&raw, "/rust/deps/compiler-crate/src/compiler%d.rs\x00", n)
	}
	for n := 0; n < 20; n++ {
		fmt.Fprintf(&raw, `C:\Users\builder\.cargo\registry\src\index\crate%d\src\lib.rs`+"\x00", n)
	}
	for _, path := range []string{"src/lib.rs", "src/transport.rs", `C:\Users\builder\AndroidStudioProjects\native\src\lib.rs`, "/home/author/private-project/src/commands.rs"} {
		raw.WriteString(path + "\x00")
	}
	refs, limited := NativeContextReferences(nativeELFFixture(nil, []byte(raw.String())))
	if !limited || len(refs) != 16 {
		t.Fatalf("expected capped 16 ranked build paths: limited=%t refs=%d", limited, len(refs))
	}
	for index, want := range []string{`C:\Users\builder\AndroidStudioProjects\native\src\lib.rs`, "/home/author/private-project/src/commands.rs", "src/lib.rs", "src/transport.rs"} {
		if refs[index].Kind != "build_source_paths" || refs[index].Value != want {
			t.Fatalf("late higher-priority path excluded/reordered at %d: got %q want %q", index, refs[index].Value, want)
		}
	}
	for _, ref := range refs[4:] {
		if !strings.Contains(ref.Value, `.cargo\registry`) {
			t.Fatalf("compiler source displaced registry path: %q", ref.Value)
		}
	}
}

func TestNativeContextShortRustConcatPreservesRawAndPath(t *testing.T) {
	value := strings.Repeat("error ", 7) + "no x25519 key_sharesh:noextRustProtocolError" + strings.Repeat(" suffix", 7)
	const userPath = `C:\Users\author\AndroidStudioProjects\transport\src\reality.rs`
	data := nativeELFFixture(nil, []byte(".cargo/registry\x00"+userPath+"\x00"+value+"\x00"))
	refs, _ := NativeContextReferences(data)
	var foundKey, foundPath bool
	for _, ref := range refs {
		if ref.Kind == "key_exchange_reference" {
			foundKey = ref.Value == value && len(ref.Previews) > 0 && strings.Contains(ref.Previews[0].Value, "x25519") && len(ref.Previews[0].Value) <= 70
		}
		if ref.Kind == "build_source_paths" && ref.Value == userPath {
			foundPath = len(ref.Previews) == 0
		}
	}
	if !foundKey || !foundPath {
		t.Fatalf("Rust preview or full author path lost: key=%t path=%t refs=%+v", foundKey, foundPath, refs)
	}
}

func TestNativeContextConcatPathPreviewRetainsWholeAuthorPath(t *testing.T) {
	const path = `C:\Users\author\AndroidStudioProjects\NativeTransport\src\reality.rs`
	value := strings.Repeat("diagnostic prefix ", 30) + path + strings.Repeat(" diagnostic suffix", 30)
	refs, _ := NativeContextReferences(nativeELFFixture(nil, []byte(value+"\x00")))
	for _, ref := range refs {
		if ref.Kind == "build_source_paths" && ref.Value == value && len(ref.Previews) > 0 && strings.Contains(ref.Previews[0].Value, path) {
			return
		}
	}
	t.Fatalf("author path within merged literal was truncated: %+v", refs)
}

func TestNativeContextPreviewsPreserveUnicodeOffsetsAndEveryKind(t *testing.T) {
	const prefix = "\u0130\u212a\u023a"
	value := strings.Repeat(prefix, 80) + "vless" + strings.Repeat(" padding ", 60) + "SmsManager" + strings.Repeat(" trailing ", 60) + "metamask.io"
	data := nativeELFFixture(nil, []byte(value+"\x00"))
	refs, _ := NativeContextReferences(data)
	found := make(map[string]bool)
	for _, ref := range refs {
		found[ref.Kind] = ref.Value == value && len(ref.Previews) > 0
		for _, preview := range ref.Previews {
			if !bytes.Equal(data[preview.Offset:preview.Offset+uint64(len(preview.Value))], []byte(preview.Value)) {
				t.Fatal("Unicode case conversion shifted raw preview offsets")
			}
		}
	}
	for _, kind := range []string{"proxy_tunnel", "android_api_reference", "brand_reference"} {
		if !found[kind] {
			t.Fatalf("long Rust string lost a category: %s refs=%+v", kind, refs)
		}
	}
}
