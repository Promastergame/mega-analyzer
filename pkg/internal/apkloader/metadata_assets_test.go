package apkloader

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const metadataTestKey = "00112233445566778899aabbccddeeff"
const metadataTestSalt = "0123456789abcdef"

func writeMetadataFixture(t *testing.T, root string, mapping map[string]string, payloads map[string][]byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	meta, _ := json.Marshal(map[string]any{"xor_key": metadataTestKey, "salt": metadataTestSalt, "mapping": mapping})
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(metadataAssetPath)), meta, 0600); err != nil {
		t.Fatal(err)
	}
	key, _ := hex.DecodeString(metadataTestKey + metadataTestSalt)
	salt, _ := hex.DecodeString(metadataTestSalt)
	for name, plaintext := range payloads {
		header := append([]byte("ZM26"), salt...)
		header = append(header, make([]byte, 8)...)
		for i, value := range plaintext {
			header = append(header, value^key[i%len(key)])
		}
		if err := os.WriteFile(filepath.Join(root, "assets", name), header, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRecoverMetadataAssetsValidatesAndInventoriesEnvelopes(t *testing.T) {
	root := t.TempDir()
	want := []byte(`{"serverUrl":"ENC:still-opaque","help":"https://example.org/support","label":"hello"}`)
	writeMetadataFixture(t, root, map[string]string{"server_config.json": "0.bt", "monitor_config.json": "1.bt"},
		map[string][]byte{"0.bt": want, "1.bt": []byte("unsupported inner encryption"), "2.bt": []byte("opaque unmapped asset")})
	got := RecoverMetadataAssets(root)
	if got == nil || len(got.Assets) != 1 || !bytes.Equal(got.Assets[0].JSON, want) || got.Assets[0].LogicalName != "server_config.json" {
		t.Fatalf("complete JSON not recovered: %+v", got)
	}
	if strings.Join(got.OpaquePaths, ",") != "assets/1.bt" || strings.Join(got.UnmappedPaths, ",") != "assets/2.bt" || len(got.Issues) != 1 {
		t.Fatalf("mapped unresolved config and unmapped inventory were conflated: %+v", got)
	}
}

func TestRecoverMetadataAssetsFromEmbeddedMapKeepsOpaqueMappedEnvelope(t *testing.T) {
	root := t.TempDir()
	writeMetadataFixture(t, root,
		map[string]string{"server_config.json": "0.bt", "monitor_config.json": "1.bt"},
		map[string][]byte{
			"0.bt": []byte(`{"serverUrl":"wss://sync.example/socket"}`),
			"1.bt": []byte("opaque inner encryption"),
			"2.bt": []byte("unmapped sibling"),
		})
	entries := map[string][]byte{}
	for _, name := range []string{"zm26_meta.json", "0.bt", "1.bt", "2.bt"} {
		data, err := os.ReadFile(filepath.Join(root, "assets", name))
		if err != nil {
			t.Fatal(err)
		}
		entries["assets/"+name] = data
	}

	got := RecoverMetadataAssetsFromMap(entries)
	if got == nil || len(got.Assets) != 1 || got.Assets[0].LogicalName != "server_config.json" {
		t.Fatalf("mapped JSON was not recovered from validated entries: %+v", got)
	}
	if len(got.OpaquePaths) != 1 || got.OpaquePaths[0] != "assets/1.bt" {
		t.Fatalf("opaque mapped envelope was not retained: %+v", got)
	}
	if len(got.UnmappedPaths) != 1 || got.UnmappedPaths[0] != "assets/2.bt" {
		t.Fatalf("unmapped sibling envelope was not inventoried: %+v", got)
	}
}

func TestRecoverMetadataAssetsRejectsUnprovenData(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"delimiter-only", []byte(`{"key":`)},
		{"scalar", []byte(`"ordinary string"`)},
		{"invalid-utf8", []byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeMetadataFixture(t, root, map[string]string{"config.json": "0.bt"}, map[string][]byte{"0.bt": tc.data})
			got := RecoverMetadataAssets(root)
			if got == nil || len(got.Assets) != 0 || len(got.Issues) != 1 {
				t.Fatalf("unproven plaintext accepted: %+v", got)
			}
		})
	}
}

func TestRecoverMetadataAssetsRejectsTraversalHeaderAndByteLimits(t *testing.T) {
	root := t.TempDir()
	writeMetadataFixture(t, root,
		map[string]string{"escape.json": "../outside.bt", "wrong.json": "0.bt", "big.json": "1.bt"},
		map[string][]byte{"0.bt": []byte(`{"ok":true}`)})
	wrong := filepath.Join(root, "assets", "0.bt")
	data, _ := os.ReadFile(wrong)
	data[4] ^= 0xff
	if err := os.WriteFile(wrong, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "1.bt"), make([]byte, metadataAssetMaxJSON+1), 0600); err != nil {
		t.Fatal(err)
	}
	got := RecoverMetadataAssets(root)
	if got == nil || len(got.Assets) != 0 || len(got.Issues) != 3 {
		t.Fatalf("invalid path, salt or oversized asset was accepted: %+v", got)
	}
}

func TestRecoverMetadataAssetsAbsentMetadataIsQuiet(t *testing.T) {
	if got := RecoverMetadataAssets(t.TempDir()); got != nil {
		t.Fatalf("ordinary app gained an encryption finding: %+v", got)
	}
}

// Optional regression against the local specimen. Only its bounded assets are
// extracted and DEX is parsed statically; application code is never executed.
func TestRecoverMetadataAssetsLocalSample(t *testing.T) {
	sample := filepath.Join("..", "..", "..", "viruses", "ecdd92123fbe0f566c88b94965e26203c9fd99ef62c9316beede94f212cd0c25.apk")
	z, err := zip.OpenReader(sample)
	if os.IsNotExist(err) {
		t.Skip("local APK regression specimen unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, entry := range z.File {
		if entry.Name != "classes2.dex" && entry.Name != metadataAssetPath && !(strings.HasPrefix(entry.Name, "assets/") && strings.HasSuffix(entry.Name, ".bt")) {
			continue
		}
		if entry.UncompressedSize64 > 32<<20 || !validMetadataAssetName(entry.Name) {
			t.Fatalf("unexpected regression asset: %s", entry.Name)
		}
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(r, 32<<20+1))
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(entry.Name)), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	got := RecoverMetadataAssets(root)
	if got == nil || len(got.Assets) != 3 || len(got.OpaquePaths) != 1 || len(got.UnmappedPaths) != 7 {
		t.Fatalf("sample configuration recovery changed: %+v", got)
	}
	foundServer := false
	for _, asset := range got.Assets {
		if asset.LogicalName == "server_config.json" {
			var config map[string]any
			if err := json.Unmarshal(asset.JSON, &config); err != nil {
				t.Fatal(err)
			}
			foundServer = config["serverUrl"] == "ws://8.209.228.15:8889" &&
				config["webUrl"] == "https://www.trendmicro.com/ja_jp/forHome/products/vbm.html" &&
				config["deviceKeySalt"] == "k9Xm2Pv7Rq4Wc8Zn1Bf5Ht3Ld6Js0Yg" &&
				asset.InnerDecoded == 3 && asset.DecoderSource == "classes2.dex" && asset.DecoderMethod != ""
		}
	}
	if !foundServer {
		t.Fatal("server configuration missing or DEX-proven inner ENC endpoints not decoded")
	}
}

func metadataSampleParser(t *testing.T) *DEXParser {
	t.Helper()
	sample := filepath.Join("..", "..", "..", "viruses", "ecdd92123fbe0f566c88b94965e26203c9fd99ef62c9316beede94f212cd0c25.apk")
	z, err := zip.OpenReader(sample)
	if os.IsNotExist(err) {
		t.Skip("local APK regression specimen unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	for _, entry := range z.File {
		if entry.Name != "classes2.dex" {
			continue
		}
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		data, err := io.ReadAll(io.LimitReader(r, 32<<20+1))
		if err != nil || len(data) > 32<<20 {
			t.Fatal("sample DEX exceeds regression read budget", err)
		}
		p, err := ParseDEXLazy(context.Background(), data)
		if err != nil {
			t.Fatal(err)
		}
		// Mutation regressions below operate on the resident bytecode snapshot.
		// Production uses lazy release; keep this test snapshot resident so a
		// later resolver read cannot reload the unmodified fixture bytes.
		p.lazyCode = false
		t.Cleanup(func() { p.Close() })
		return p
	}
	t.Fatal("sample classes2.dex absent")
	return nil
}

func TestMetadataENCRejectsChangedCodeReferencesAndUnrelatedMarker(t *testing.T) {
	for _, variant := range []string{"opcode", "base64-reference", "helper-reference", "charset-reference", "swapped-range-field", "type-reference", "string-reference", "prefix", "prefix-branch", "substring-offset"} {
		t.Run(variant, func(t *testing.T) {
			p := metadataSampleParser(t)
			if got := metadataENCFromDEX(context.Background(), p); got == nil {
				t.Fatal("known decoder not recognized before mutation")
			}
			switch variant {
			case "opcode":
				for _, c := range p.GetClasses() {
					if c.ClassName == "Ln01;" {
						for _, m := range c.DirectMethods {
							if m.Name == "a0" {
								m.EnsureCode().Insns[0] ^= 1
							}
						}
					}
				}
			case "base64-reference":
				for _, m := range p.methods {
					if m.ClassName == "Landroid/util/Base64;" && m.MethodName == "decode" {
						m.MethodName = "unrelated"
					}
				}
			case "helper-reference":
				for _, m := range p.methods {
					if m.ClassName == "Le60;" && m.MethodName == "e9" {
						m.MethodName = "unrelated"
					}
				}
			case "charset-reference", "swapped-range-field":
				for _, f := range p.fields {
					if variant == "charset-reference" && f.ClassName == "Lgx;" && f.FieldName == "a0" {
						f.FieldName = "utf16"
					} else if variant == "swapped-range-field" && f.ClassName == "Lv50;" && f.FieldName == "a0" {
						f.FieldName = "a1" // Both names are whitelisted; position matters.
					}
				}
			case "type-reference":
				for i, value := range p.types {
					if value == "[B" {
						p.types[i] = "[I"
					}
				}
			case "string-reference":
				for i, value := range p.strings {
					if value == "cipherText" {
						p.strings[i] = "data" // Both literals are allowed, but not interchangeable.
					}
				}
			case "prefix":
				for i, value := range p.strings {
					if value == "ENC:" {
						p.strings[i] = "unrelated"
					}
				}
			case "prefix-branch", "substring-offset":
				for _, c := range p.GetClasses() {
					if c.ClassName != "Lkh;" && c.ClassName != "Lox0;" {
						continue
					}
					for _, m := range c.DirectMethods {
						if m.ReturnType != "Ljava/lang/String;" || len(m.Parameters) != 1 || m.Parameters[0] != "Ljava/lang/String;" {
							continue
						}
						code := m.EnsureCode()
						for _, in := range DecodeMethodIR(code.Insns, nil) {
							if variant == "prefix-branch" && in.Op == 0x38 {
								code.Insns[in.Offset] = code.Insns[in.Offset]&0xff00 | 0x39
							} else if variant == "substring-offset" && in.Op == 0x12 && in.Imm == 4 {
								code.Insns[in.Offset] ^= 0x1000
							}
						}
					}
				}
			}
			if got := metadataENCFromDEX(context.Background(), p); got != nil {
				t.Fatalf("changed or disconnected decoder still accepted: %+v", got)
			}
		})
	}
}

func TestMetadataENCReadsInputKeyArrays(t *testing.T) {
	p := metadataSampleParser(t)
	before := metadataENCFromDEX(context.Background(), p)
	if before == nil {
		t.Fatal("known decoder not recognized")
	}
	for _, c := range p.GetClasses() {
		if c.ClassName != "Ln01;" {
			continue
		}
		for _, m := range c.DirectMethods {
			if m.Name != "<clinit>" {
				continue
			}
			code := m.EnsureCode()
			for _, in := range DecodeMethodIR(code.Insns, nil) {
				if in.Op == 0x26 {
					code.Insns[int64(in.Offset)+in.Imm+4] ^= 0x42
					break
				}
			}
		}
	}
	after := metadataENCFromDEX(context.Background(), p)
	if after == nil || after.keys == before.keys {
		t.Fatal("key arrays were hardcoded or input mutation ignored")
	}
}

func TestMetadataENCJSONBoundsAndPlaintextValidation(t *testing.T) {
	d := &metadataENCDecoder{}
	for i := range d.keys[0] {
		d.keys[0][i], d.keys[1][i] = byte(i*11), byte(i*7+5)
	}
	encode := func(plain string) string {
		data := []byte(plain)
		for i := range data {
			data[i] ^= d.keys[0][i%16] ^ d.keys[1][i%16]
		}
		for i := 0; i+1 < len(data); i += 2 {
			data[i], data[i+1] = data[i+1], data[i]
		}
		return "ENC:" + base64.StdEncoding.EncodeToString(data)
	}
	input, _ := json.Marshal(map[string]any{"nested": []any{encode("wss://control.example/socket"), encode("odd")}, "number": json.Number("999999999999999999"), "invalid": "ENC:invalid-base64"})
	out, count := decodeMetadataENCJSON(input, d)
	if count != 2 || !bytes.Contains(out, []byte("wss://control.example/socket")) || !bytes.Contains(out, []byte("999999999999999999")) || !bytes.Contains(out, []byte("ENC:invalid-base64")) {
		t.Fatalf("nested recovery altered unrelated values: %s (count %d)", out, count)
	}
	for _, invalid := range []string{encode("\x00invalid"), encode(string([]byte{0xff})), "ENC:" + strings.Repeat("A", 17000)} {
		if _, ok := d.decode(invalid); ok {
			t.Fatal("invalid or oversized plaintext accepted")
		}
	}
}
