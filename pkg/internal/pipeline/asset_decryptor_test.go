package pipeline

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/types"
)

func decryptorTestClass(t *testing.T, source string) *types.SmaliClass {
	t.Helper()
	reader := parser.NewSmaliParser(source)
	class, err := reader.Parse()
	if err != nil {
		t.Fatal(err)
	}
	lines := reader.Lines()
	for i := range class.Methods {
		m := &class.Methods[i]
		if m.LineStart > 0 && m.LineEnd <= len(lines) {
			m.Body = lines[m.LineStart-1 : m.LineEnd]
		}
	}
	return class
}

func TestStaticDecryptorUTF16AndXORTwoArrays(t *testing.T) {
	class := decryptorTestClass(t, `.class public Ltest/Loader;
.super Ljava/lang/Object;
.method private static d()Ljava/lang/String;
 .locals 3
 const/4 v0, 0x4
 new-array v0, v0, [C
 fill-array-data v0, :chars
 new-instance v1, Ljava/lang/String;
 invoke-direct {v1, v0}, Ljava/lang/String;-><init>([C)V
 return-object v1
 :chars
 .array-data 2
  0x61s
  0xd83ds
  0xde00s
  0x7as
 .end array-data
.end method
.method private static e()[B
 .locals 7
 const/4 v0, 0x3
 new-array v1, v0, [B
 fill-array-data v1, :a
 new-array v2, v0, [B
 fill-array-data v2, :b
 new-array v3, v0, [B
 const/4 v4, 0x0
 :loop
 if-ge v4, v0, :done
 aget-byte v5, v1, v4
 aget-byte v6, v2, v4
 xor-int v5, v5, v6
 int-to-byte v6, v5
 aput-byte v6, v3, v4
 add-int/lit8 v4, v4, 0x1
 goto :loop
 :done
 return-object v3
 :a
 .array-data 1
  -0x1t
  0x10t
  -128
 .end array-data
 :b
 .array-data 1
  0x0ft
  1
  0x7ft
 .end array-data
.end method`)
	value, err := evaluateSmaliMethod(class, "d", 0)
	if err != nil || value != "a😀z" {
		t.Fatalf("UTF16 string: %v / %v", value, err)
	}
	value, err = evaluateSmaliMethod(class, "e", 0)
	key, ok := value.([]byte)
	if err != nil || !ok || !bytes.Equal(key, []byte{0xf0, 0x11, 0xff}) {
		t.Fatalf("XOR key: %v / %v", value, err)
	}
	class.Methods[1].Body = []string{"const/4 v0, 1", "new-array v0, v0, [B", "fill-array-data v0, :bad", "return-object v0", ":bad", ".array-data 1", "not_a_number", ".end array-data"}
	if _, err := evaluateSmaliMethod(class, "e", 0); err == nil {
		t.Fatal("invalid array literal silently became a different key")
	}
}

func TestStaticDecryptorFollowsActualKeyRegister(t *testing.T) {
	body := []string{
		"invoke-static {}, Ltest/Loader;->key()[B", "move-result-object v1",
		"invoke-static {}, Ltest/Loader;->unrelated()[B", "move-result-object v2",
		"move-object v3, v1", `const-string v4, "AES"`,
		"invoke-direct {v0, v3, v4}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V",
	}
	if name, ok := backwardKeyMethod(body, 6, "v3"); !ok || name != "key" {
		t.Fatalf("unrelated key selected: %s / %t", name, ok)
	}
	body[4] = "const/4 v3, 0"
	if _, ok := backwardKeyMethod(body, 6, "v3"); ok {
		t.Fatal("overwritten key producer accepted")
	}
}

func TestStaticDecryptorAllocationBudgetBoundsStringGrowthAndArrayBlocks(t *testing.T) {
	body := []string{`const-string v0, "seed"`}
	for i := 0; i < 40; i++ {
		body = append(body, "invoke-virtual {v0, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;", "move-result-object v0")
	}
	body = append(body, "return-object v0")
	class := &types.SmaliClass{Name: "test.Loader", Methods: []types.SmaliMethod{{Name: "grow", Body: body}}}
	if _, err := evaluateSmaliMethod(class, "grow", 0); err == nil || !strings.Contains(err.Error(), "allocation budget") {
		t.Fatalf("exponential string expansion escaped allocation budget: %v", err)
	}
	budget := &decryptorEmulationBudget{bytes: decryptorMaxEmulationBytes - 10}
	arrays := []string{":one", ".array-data 1", "1", ".end array-data", ":two", ".array-data 1", "2", ".end array-data"}
	if _, err := collectArrayDataBlocks(arrays, budget); err == nil {
		t.Fatal("individual blocks bypassed the shared allocation budget")
	}
}

func mdxTestContainer(images ...[]byte) []byte {
	data := make([]byte, 8)
	copy(data, "MDX1")
	binary.LittleEndian.PutUint32(data[4:8], uint32(len(images)))
	for _, image := range images {
		data = binary.LittleEndian.AppendUint32(data, uint32(len(image)))
		data = append(data, image...)
	}
	return data
}

func encryptDecryptorTestData(t *testing.T, plain, key, xor []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	padding := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(padding)}, padding)...)
	encoded := make([]byte, aes.BlockSize+len(padded))
	for i := 0; i < aes.BlockSize; i++ {
		encoded[i] = byte(i + 1)
	}
	cipher.NewCBCEncrypter(block, encoded[:aes.BlockSize]).CryptBlocks(encoded[aes.BlockSize:], padded)
	if len(xor) > 0 {
		for i := aes.BlockSize; i < len(encoded); i++ {
			encoded[i] ^= xor[i%len(xor)]
		}
	}
	return encoded
}

func TestStaticDecryptorMDXAndGenericCarving(t *testing.T) {
	first := embeddedTestDEX()
	second := append([]byte(nil), first...)
	second[len(second)-1] ^= 1
	embeddedResealTestDEX(second)
	key := bytes.Repeat([]byte{0x31}, 32)
	for _, container := range [][]byte{mdxTestContainer(first, second), append(append(bytes.Repeat([]byte{'x'}, 5001), first...), second...)} {
		for _, xor := range [][]byte{nil, {1, 3, 5, 7}} {
			encoded := encryptDecryptorTestData(t, container, key, xor)
			plain, kind, why := probeAndDecrypt(key, "AES/CBC/PKCS5Padding", encoded, xor)
			if !bytes.Equal(plain, container) || kind == "" {
				t.Fatalf("container rejected: %s", why)
			}
			payloads, issues := decryptedCodePayloads(plain, "assets/encrypted", "static AES")
			if len(payloads) != 2 || len(issues) != 0 {
				t.Fatalf("DEX lost: %d / %+v", len(payloads), issues)
			}
			for _, payload := range payloads {
				if !payload.decrypted || !validateEmbeddedDEX(payload.data) || !strings.Contains(payload.source, "offset") {
					t.Fatalf("lost validation or offset provenance: %+v", payload)
				}
			}
			encoded[len(encoded)-1] ^= 1
			if plain, _, _ := probeAndDecrypt(key, "AES/CBC/PKCS5Padding", encoded, xor); plain != nil {
				t.Fatal("bad CBC padding accepted")
			}
		}
	}
	// A truncated frame must not be described as a complete MDX1 container.
	broken := mdxTestContainer(first, second)
	binary.LittleEndian.PutUint32(broken[8:12], 0xffffffff)
	if _, err := splitMDX1(broken, "fixture", "test"); err == nil {
		t.Fatal("MDX1 integer overflow/truncation accepted")
	}
	corrupt := append([]byte("wrapper"), first...)
	corrupt[len(corrupt)-1] ^= 1
	if payloads, _ := decryptedCodePayloads(corrupt, "fixture", "test"); len(payloads) != 0 {
		t.Fatal("checksum-corrupt DEX carved")
	}
	if plain, _, _ := probeAndDecrypt(key, "AES/CBC/PKCS5Padding", encryptDecryptorTestData(t, []byte("MDX1-no-dex"), key, nil), nil); plain != nil {
		t.Fatal("magic-only payload accepted")
	}
	unsupported := append([]byte("wrapper"), embeddedOffsetTestUnsupportedDEX()...)
	encoded := encryptDecryptorTestData(t, unsupported, key, nil)
	if plain, kind, _ := probeAndDecrypt(key, "AES/CBC/PKCS5Padding", encoded, nil); plain == nil || kind != "validated unsupported DEX 041" {
		t.Fatal("independently valid unsupported 041 disappeared from coverage")
	}
}

// Optional private fixture: only ZIP/DEX parsing and pure static math run.
func TestStaticDecryptorPrivateMDXAPK(t *testing.T) {
	sample := os.Getenv("MEGA_MDX_APK")
	if sample == "" {
		t.Skip("set MEGA_MDX_APK to the local MDX1 APK")
	}
	archive, err := zip.OpenReader(sample)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	read := func(name string) []byte {
		for _, entry := range archive.File {
			if entry.Name != name {
				continue
			}
			r, err := entry.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			data, err := io.ReadAll(io.LimitReader(r, decryptorMaxAssetBytes+1))
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		t.Fatalf("missing %s", name)
		return nil
	}
	bundle, err := apkloader.CollectDEXOwnedBundleBytes(context.Background(), read("classes.dex"), apkloader.OwnedDEXOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var plan decryptPlan
	var loader *types.SmaliClass
	for _, unit := range bundle.Classes {
		class := decryptorTestClass(t, string(unit.IR))
		var ok bool
		var reason string
		plan, ok, reason, _ = buildDecryptPlan("classes.dex", class)
		if !ok {
			t.Logf("%s: %s\n%s", class.Name, reason, unit.IR)
			continue
		}
		loader = class
		break
	}
	if plan.assetName != "fpcljssodx" || hex.EncodeToString(plan.key) != "cbfa83380f4b1f9b74809a1a79aacd8c9055cba19b8000c8b1c1e6574604312e" {
		t.Fatalf("asset/key not resolved: asset=%q key=%x method=%s", plan.assetName, plan.key, plan.keyMethod)
	}
	plain, kind, reason := probeAndDecrypt(plan.key, plan.cipherMsg, read("assets/"+plan.assetName), nil)
	if kind != "MDX1" || len(plain) != 6736124 {
		t.Fatalf("MDX1 decryption: kind=%s len=%d why=%s", kind, len(plain), reason)
	}
	payloads, issues := decryptedCodePayloads(plain, "assets/"+plan.assetName, plan.cipherMsg)
	if len(payloads) != 17 || len(issues) != 0 {
		t.Fatalf("MDX1 members: %d / %+v", len(payloads), issues)
	}
	classes := 0
	for _, payload := range payloads {
		classes += int(binary.LittleEndian.Uint32(payload.data[96:100]))
	}
	if classes != 3743 {
		t.Fatalf("class count: %d", classes)
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", plan.assetName), read("assets/"+plan.assetName), 0600); err != nil {
		t.Fatal(err)
	}
	result := types.NewAnalysisResult(root)
	result.Files["loader.smali"] = &types.FileAnalysis{Path: "loader.smali", SmaliClass: loader}
	p := &Pipeline{result: result}
	if payloads := p.decryptProtectedAssets(root); len(payloads) != 17 || result.CodeRecovery == nil || result.CodeRecovery.DecryptedPayloads != 1 || result.CodeRecovery.UnresolvedSources != 0 {
		t.Fatalf("end-to-end static recovery or asset counter: %d / %+v", len(payloads), result.CodeRecovery)
	}
	t.Logf("%s: %d validated DEX, %d classes, %d decrypted bytes", fmt.Sprint(plan.assetName), len(payloads), classes, len(plain))
}
