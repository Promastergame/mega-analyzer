package pipeline

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
)

const staticXORTestSmali = `.class public Lasset/Codec;
.super Ljava/lang/Object;
.method public static xor([BLjava/lang/String;)[B
 .registers 9
 invoke-virtual {p1}, Ljava/lang/String;->getBytes()[B
 move-result-object v0
 array-length v1, p0
 new-array v2, v1, [B
 const/4 v3, 0
 :loop
 if-ge v3, v1, :done
 aget-byte v4, p0, v3
 array-length v5, v0
 rem-int v5, v3, v5
 aget-byte v5, v0, v5
 xor-int/2addr v4, v5
 int-to-byte v4, v4
 aput-byte v4, v2, v3
 add-int/lit8 v3, v3, 1
 goto :loop
 :done
 return-object v2
.end method
.method public static read(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;
 .registers 6
 invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;
 move-result-object v0
 invoke-virtual {v0, p1}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;
 move-result-object v0
 invoke-virtual {v0}, Ljava/io/InputStream;->available()I
 move-result v1
 new-array v1, v1, [B
 invoke-virtual {v0, v1}, Ljava/io/InputStream;->read([B)I
 const-string v2, "distinct-key-17"
 invoke-static {v1, v2}, Lasset/Codec;->xor([BLjava/lang/String;)[B
 move-result-object v1
 new-instance v2, Ljava/lang/String;
 invoke-direct {v2, v1}, Ljava/lang/String;-><init>([B)V
 return-object v2
.end method
.method public static consumer(Landroid/content/Context;)V
 .registers 3
 const-string v0, "document.conf"
 invoke-static {p0, v0}, Lasset/Codec;->read(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;
 move-result-object v0
 return-void
.end method
`

func staticXORTestIndex(t *testing.T, text string) *embeddedCodeIndex {
	t.Helper()
	data, _, err := apkloader.AssembleSmaliText("Codec.smali", text, 28)
	if err != nil {
		t.Fatal(err)
	}
	index, err := newEmbeddedDEXIndex(context.Background(), data, "fixture.dex", false)
	if err != nil {
		t.Fatal(err)
	}
	return index
}

func staticXORTestEncode(plain []byte) []byte {
	key := []byte("distinct-key-17")
	data := make([]byte, len(plain))
	for i, value := range plain {
		data[i] = value ^ key[i%len(key)]
	}
	return data
}

func TestStaticXORAssetsEvaluatesExactReferencedHelper(t *testing.T) {
	index := staticXORTestIndex(t, staticXORTestSmali)
	plain := []byte("<!doctype html><html><body>operator chat</body></html>")
	assets := map[string][]byte{"document.conf": staticXORTestEncode(plain), "unreferenced.html": staticXORTestEncode(plain)}
	recovered := recoverStaticXORAssets(context.Background(), index, assets)
	if len(recovered) != 1 || recovered[0].Kind != "html" || recovered[0].Name != "assets/document.conf" || !bytes.Equal(recovered[0].Data, plain) {
		t.Fatalf("exact referenced HTML not recovered: %+v", recovered)
	}
	if !strings.Contains(recovered[0].Proof, "exact bounded pure evaluation") || recovered[0].Line <= 0 || !strings.Contains(recovered[0].Source, "Codec.smali") {
		t.Fatalf("source/decryption provenance missing: %+v", recovered[0])
	}
	// A similar-looking method with a different concrete operation must not
	// be replaced by a guessed repeating-XOR implementation.
	index = staticXORTestIndex(t, strings.Replace(staticXORTestSmali, "xor-int/2addr v4, v5", "xor-int/2addr v4, v5\n add-int/lit8 v4, v4, 47", 1))
	if found := recoverStaticXORAssets(context.Background(), index, assets); len(found) != 0 {
		t.Fatalf("modified helper falsely decoded using guessed XOR: %+v", found)
	}
}

func TestStaticXORAssetsRejectsUnboundInputAndInvalidData(t *testing.T) {
	for _, mutation := range []struct{ old, replacement string }{
		{"->read([B)I", "->read()I"},
		{"->open(Ljava/lang/String;)Ljava/io/InputStream;", "->other(Ljava/lang/String;)Ljava/io/InputStream;"},
		{"const-string v0, \"document.conf\"", "const-string v0, \"../document.conf\""},
		{"const-string v2, \"distinct-key-17\"", "const/4 v3, 4\n new-array v1, v3, [B\n const-string v2, \"distinct-key-17\""},
		{"invoke-virtual {v0, v1}, Ljava/io/InputStream;->read([B)I", "sput-object v1, Lasset/Codec;->saved:[B\n invoke-virtual {v0, v1}, Ljava/io/InputStream;->read([B)I\n invoke-static {}, Lasset/Codec;->mutate()V"},
	} {
		text := strings.Replace(staticXORTestSmali, mutation.old, mutation.replacement, 1)
		index := staticXORTestIndex(t, text)
		if found := recoverStaticXORAssets(context.Background(), index, map[string][]byte{"document.conf": staticXORTestEncode([]byte("<html><body>hello</body></html>"))}); len(found) != 0 {
			t.Fatalf("unbound or traversal input accepted: %+v", mutation)
		}
	}
	index := staticXORTestIndex(t, staticXORTestSmali)
	for _, plain := range [][]byte{{0, 255, 2, 23}, []byte("\x00not text"), []byte("1234")} {
		if found := recoverStaticXORAssets(context.Background(), index, map[string][]byte{"document.conf": staticXORTestEncode(plain)}); len(found) != 0 {
			t.Fatalf("invalid/plain binary accepted: %q", plain)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if found := recoverStaticXORAssets(ctx, index, map[string][]byte{"document.conf": staticXORTestEncode([]byte("<html><body>hello</body></html>"))}); len(found) != 0 {
		t.Fatal("cancelled pass evaluated data")
	}
}

func TestStaticXORAssetsUsesActualOpenArgument(t *testing.T) {
	plain := []byte("<!doctype html><html><body>actual document</body></html>")
	for _, variant := range []struct {
		name, assignment string
		wanted           string
	}{
		{"constant replaces parameter", "const-string p1, \"actual.conf\"", "assets/actual.conf"},
		{"unresolved replaces parameter", "move-object p1, p0", ""},
	} {
		t.Run(variant.name, func(t *testing.T) {
			text := strings.Replace(staticXORTestSmali, "invoke-virtual {v0, p1},", variant.assignment+"\n invoke-virtual {v0, p1},", 1)
			index := staticXORTestIndex(t, text)
			found := recoverStaticXORAssets(context.Background(), index, map[string][]byte{
				"document.conf": staticXORTestEncode(plain), "actual.conf": staticXORTestEncode(plain),
			})
			if variant.wanted == "" {
				if len(found) != 0 {
					t.Fatalf("overwritten parameter invented a caller-supplied asset: %+v", found)
				}
			} else if len(found) != 1 || found[0].Name != variant.wanted || !bytes.Equal(found[0].Data, plain) {
				t.Fatalf("loader did not retain its concrete open argument: %+v", found)
			}
		})
	}
}

func TestStaticXORAssetsFixedLoaderNamesRetainOpenSite(t *testing.T) {
	text := strings.Replace(staticXORTestSmali, "invoke-virtual {v0, p1}, Landroid/content/res/AssetManager;->open", "const-string p1, \"document.conf\"\n invoke-virtual {v0, p1}, Landroid/content/res/AssetManager;->open", 1)
	start := strings.Index(text, ".method public static consumer(")
	text = text[:start]
	index := staticXORTestIndex(t, text)
	found := recoverStaticXORAssets(context.Background(), index, map[string][]byte{"document.conf": staticXORTestEncode([]byte("<html><body>inline fixed name</body></html>"))})
	if len(found) != 1 || found[0].Line <= 0 || !strings.Contains(found[0].Source, "Codec.smali") {
		t.Fatalf("fixed-name loader lost its concrete open source: %+v", found)
	}
}

func TestStaticXORAssetsAllowsBoundedLongTransformation(t *testing.T) {
	// A concrete owned loop with extra harmless instructions needs more than
	// the ordinary string-fold budget, while remaining under the asset budget.
	text := strings.Replace(staticXORTestSmali, "int-to-byte v4, v4", strings.Repeat("nop\n ", 100)+"int-to-byte v4, v4", 1)
	index := staticXORTestIndex(t, text)
	plain := []byte("<html><body>" + strings.Repeat("bounded asset ", 3500) + "</body></html>")
	found := recoverStaticXORAssets(context.Background(), index, map[string][]byte{"document.conf": staticXORTestEncode(plain)})
	if len(found) != 1 || !bytes.Equal(found[0].Data, plain) {
		t.Fatalf("valid bounded asset larger than ordinary fold work disappeared: count=%d", len(found))
	}
}

func TestStaticXORAssetsRequiresOpenBeforeRead(t *testing.T) {
	text := strings.Replace(staticXORTestSmali, " invoke-virtual {v0}, Ljava/io/InputStream;->available()I\n move-result v1\n new-array v1, v1, [B\n invoke-virtual {v0, v1}, Ljava/io/InputStream;->read([B)I\n", "", 1)
	text = strings.Replace(text, " invoke-virtual {p0}, Landroid/content/Context;->getAssets()", " const/4 v1, 4\n new-array v1, v1, [B\n const/4 v0, 0\n invoke-virtual {v0, v1}, Ljava/io/InputStream;->read([B)I\n invoke-virtual {p0}, Landroid/content/Context;->getAssets()", 1)
	index := staticXORTestIndex(t, text)
	if found := recoverStaticXORAssets(context.Background(), index, map[string][]byte{"document.conf": staticXORTestEncode([]byte("<html><body>unrelated read</body></html>"))}); len(found) != 0 {
		t.Fatalf("a later open supplied an unrelated earlier stream read: %+v", found)
	}
}

func TestStaticXORAssetsRequiresFullFreshAssetBuffer(t *testing.T) {
	plain := []byte("<html><body>complete archived asset</body></html>")
	for _, variant := range []struct{ name, old, replacement string }{
		{"truncated buffer", "new-array v1, v1, [B", "const/4 v1, 1\n new-array v1, v1, [B"},
		{"enlarged buffer", "new-array v1, v1, [B", "add-int/lit8 v1, v1, 1\n new-array v1, v1, [B"},
		{"other available receiver", "invoke-virtual {v0}, Ljava/io/InputStream;->available()I", "invoke-virtual {p0}, Ljava/io/InputStream;->available()I"},
		{"consumed stream", "invoke-virtual {v0}, Ljava/io/InputStream;->available()I", "invoke-virtual {v0}, Ljava/io/InputStream;->read()I\n invoke-virtual {v0}, Ljava/io/InputStream;->available()I"},
		{"consumed after available", "new-array v1, v1, [B", "new-array v1, v1, [B\n const/4 v3, 1\n invoke-virtual {v0, v3}, Ljava/io/InputStream;->skip(J)J"},
		{"escaped stream", "invoke-virtual {v0}, Ljava/io/InputStream;->available()I", "move-object v3, v0\n invoke-virtual {v3}, Ljava/io/InputStream;->read()I\n invoke-virtual {v0}, Ljava/io/InputStream;->available()I"},
	} {
		t.Run(variant.name, func(t *testing.T) {
			index := staticXORTestIndex(t, strings.Replace(staticXORTestSmali, variant.old, variant.replacement, 1))
			if found := recoverStaticXORAssets(context.Background(), index, map[string][]byte{"document.conf": staticXORTestEncode(plain)}); len(found) != 0 {
				t.Fatalf("loader with different actual input decoded full asset: %+v", found)
			}
		})
	}
}

func TestStaticXORAssetsOversizedReferencedInputRecordsBudget(t *testing.T) {
	index := staticXORTestIndex(t, staticXORTestSmali)
	if found := recoverStaticXORAssets(context.Background(), index, map[string][]byte{"document.conf": make([]byte, staticXORAssetMaxBytes+1)}); len(found) != 0 || !index.staticAssetBudgeted {
		t.Fatalf("oversized referenced input lost coverage issue: assets=%d budgeted=%v", len(found), index.staticAssetBudgeted)
	}
	index = staticXORTestIndex(t, staticXORTestSmali)
	if found := recoverStaticXORAssets(context.Background(), index, map[string][]byte{"document.conf": staticXORTestEncode([]byte("1234"))}); len(found) != 0 || index.staticAssetBudgeted {
		t.Fatalf("ordinary unsupported content claimed budget exhaustion: assets=%d budgeted=%v", len(found), index.staticAssetBudgeted)
	}
}

func TestStaticXORArraySizeRequiresDominatingUniqueConstant(t *testing.T) {
	t.Run("wide high-word overwrite", func(t *testing.T) {
		body := strings.Split(".method static consumer()V\n .registers 3\n const/4 v1, 4\n const-wide/16 v0, 0\n new-array v2, v1, [B\n return-void\n.end method", "\n")
		if value, ok := staticXORDominatingArraySize(body, 4, "v1"); ok {
			t.Fatalf("wide high-word overwrite retained stale size %d", value)
		}
	})
	for _, variant := range []struct {
		name, prefix string
		valid        bool
	}{
		{"dominates joined block", "const/16 v0, 13\n if-eqz p0, :join\n :join\n", true},
		{"skipped assignment", "if-eqz p0, :join\n const/16 v0, 13\n :join\n", false},
		{"alternate assignment", "const/16 v0, 13\n if-eqz p0, :join\n const/16 v0, 14\n :join\n", false},
		{"wide overwrite", "const/16 v0, 13\n const-wide/16 v0, 1\n :join\n", false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			body := strings.Split(".method static consumer(I)V\n .registers 4\n "+variant.prefix+"new-array v1, v0, [B\n return-void\n.end method", "\n")
			use := 0
			for i, line := range body {
				if strings.HasPrefix(strings.TrimSpace(line), "new-array") {
					use = i
				}
			}
			value, ok := staticXORDominatingArraySize(body, use, "v0")
			if ok != variant.valid || ok && value != 13 {
				t.Fatalf("array length proof: value=%d valid=%v", value, ok)
			}
		})
	}
}

func TestStaticXORAssetsInstanceLoaderKeepsReceiverSeparate(t *testing.T) {
	text := strings.Replace(staticXORTestSmali, ".method public static read(", ".method public read(", 1)
	text = strings.Replace(text, "invoke-virtual {p0}, Landroid/content/Context;->getAssets()", "invoke-virtual {p1}, Landroid/content/Context;->getAssets()", 1)
	text = strings.Replace(text, "invoke-virtual {v0, p1}, Landroid/content/res/AssetManager;->open", "invoke-virtual {v0, p2}, Landroid/content/res/AssetManager;->open", 1)
	text = strings.Replace(text, "invoke-static {p0, v0}, Lasset/Codec;->read", "new-instance v1, Lasset/Codec;\n invoke-direct {v1}, Lasset/Codec;-><init>()V\n invoke-virtual {v1, p0, v0}, Lasset/Codec;->read", 1)
	text += ".method public constructor <init>()V\n .registers 1\n invoke-direct {p0}, Ljava/lang/Object;-><init>()V\n return-void\n.end method\n"
	index := staticXORTestIndex(t, text)
	plain := []byte("<html><body>instance loader</body></html>")
	found := recoverStaticXORAssets(context.Background(), index, map[string][]byte{"document.conf": staticXORTestEncode(plain)})
	if len(found) != 1 || !bytes.Equal(found[0].Data, plain) {
		t.Fatalf("instance receiver changed the asset-name argument: %+v", found)
	}
}

func TestStaticXORAssetsNameFromLiteralArraysAfterJoin(t *testing.T) {
	text := strings.Replace(staticXORTestSmali, ".method public static consumer(Landroid/content/Context;)V\n .registers 3", ".method public static consumer(Landroid/content/Context;)V\n .registers 6", 1)
	name := `const/16 v2, 13
 if-eqz p0, :join
 :join
 new-array v0, v2, [B
 fill-array-data v0, :name_data
 const/4 v3, 1
 new-array v1, v3, [B
 fill-array-data v1, :key_data
 invoke-static {v0, v1}, Lasset/Codec;->name([B[B)Ljava/lang/String;
 move-result-object v0`
	text = strings.Replace(text, `const-string v0, "document.conf"`, name, 1)
	text = strings.Replace(text, " return-void\n.end method\n", ` return-void
 :name_data
 .array-data 1
  0x64
  0x6f
  0x63
  0x75
  0x6d
  0x65
  0x6e
  0x74
  0x2e
  0x63
  0x6f
  0x6e
  0x66
 .end array-data
 :key_data
 .array-data 1
  0
 .end array-data
.end method
`, 1)
	text += `.method static name([B[B)Ljava/lang/String;
 .registers 3
 new-instance v0, Ljava/lang/String;
 invoke-direct {v0, p0}, Ljava/lang/String;-><init>([B)V
 return-object v0
.end method
`
	plain := []byte("<html><body>joined name</body></html>")
	for _, variant := range []struct {
		name, text string
		valid      bool
	}{
		{"dominating length", text, true},
		{"uninitialized path", strings.Replace(text, "const/16 v2, 13\n if-eqz p0, :join", "if-eqz p0, :join\n const/16 v2, 13", 1), false},
		{"array differs from allocation", strings.Replace(text, "new-array v0, v2, [B", "const/16 v2, 14\n new-array v0, v2, [B", 1), false},
		{"escaped name array", strings.Replace(text, "fill-array-data v0, :name_data", "fill-array-data v0, :name_data\n sput-object v0, Lasset/Codec;->saved:[B\n invoke-static {}, Lasset/Codec;->mutate()V", 1), false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			index := staticXORTestIndex(t, variant.text)
			found := recoverStaticXORAssets(context.Background(), index, map[string][]byte{"document.conf": staticXORTestEncode(plain)})
			if variant.valid && (len(found) != 1 || !bytes.Equal(found[0].Data, plain)) || !variant.valid && len(found) != 0 {
				t.Fatalf("concrete array-name provenance: expected recovery=%v, got %+v", variant.valid, found)
			}
		})
	}
}

func TestStaticXORAssetsRuntimeNamePatternInventoriesCandidates(t *testing.T) {
	text := strings.Replace(staticXORTestSmali, ".method public static consumer(Landroid/content/Context;)V\n .registers 3", ".method public static consumer(Landroid/content/Context;Ljava/lang/String;)V\n .registers 4", 1)
	text = strings.Replace(text, `const-string v0, "document.conf"`, `new-instance v0, Ljava/lang/StringBuilder;
 invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
 invoke-virtual {v0, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
 const-string v1, ".tpl"
 invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
 invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
 move-result-object v0`, 1)
	plain := []byte("<html><body>runtime selected template</body></html>")
	assets := map[string][]byte{"first.tpl": staticXORTestEncode(plain), "second.tpl": staticXORTestEncode(plain), "unrelated.bin": staticXORTestEncode(plain)}
	for _, variant := range []struct {
		name, text string
		valid      bool
	}{
		{"actual pattern", text, true},
		{"no literal constraint", strings.Replace(text, `const-string v1, ".tpl"`, `const-string v1, ""`, 1), false},
		{"escaped builder", strings.Replace(text, "invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()", "sput-object v0, Lasset/Codec;->builder:Ljava/lang/StringBuilder;\n invoke-static {}, Lasset/Codec;->mutate()V\n invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()", 1), false},
		{"join before result", strings.Replace(text, "invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()", "if-eqz p1, :joined\n :joined\n invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()", 1), false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			index := staticXORTestIndex(t, variant.text)
			found := recoverStaticXORAssets(context.Background(), index, assets)
			if !variant.valid {
				if len(found) != 0 {
					t.Fatalf("unbound filename pattern recovered candidates: %+v", found)
				}
				return
			}
			if len(found) != 2 || found[0].Name != "assets/first.tpl" || found[1].Name != "assets/second.tpl" {
				t.Fatalf("runtime expression did not restrict the existing inventory: %+v", found)
			}
			for _, asset := range found {
				if !bytes.Equal(asset.Data, plain) || !strings.Contains(asset.Proof, "runtime filename selection unverified") || asset.Line <= 0 {
					t.Fatalf("candidate lost exact bytes, provenance, or limitation: %+v", asset)
				}
			}
		})
	}
}

func TestStaticXORAssetClassificationUsesContent(t *testing.T) {
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, image.NewRGBA(image.Rect(0, 0, 32, 32))); err != nil {
		t.Fatal(err)
	}
	value := []byte(base64.StdEncoding.EncodeToString(encoded.Bytes()))
	kind, data, proof := classifyStaticAssetPlaintext(value)
	if kind != "png" || !bytes.Equal(data, encoded.Bytes()) || !strings.Contains(proof, "PNG 32x32") {
		t.Fatalf("base64 icon misclassified as configuration: %q %q", kind, proof)
	}
	for _, input := range []string{`{"endpoint":"https://test.invalid"}`, `<!DOCTYPE html><html></html>`, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{212, 17, 154, 87}, 16))} {
		if kind, _, _ := classifyStaticAssetPlaintext([]byte(input)); kind == "" {
			t.Errorf("validated text format rejected: %q", input)
		}
	}
	for _, name := range []string{"../bad", "/absolute", "C:/bad", "x/../bad", "bad\\file", "bad\x00file"} {
		if staticXORAssetName(name) {
			t.Errorf("unsafe asset name accepted: %q", name)
		}
	}
}

const staticXORTestAES = `.method public static decrypt(Ljava/lang/String;)Ljava/lang/String;
 .registers 8
 const-string v0, "0123456789abcdef"
 invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B
 move-result-object v0
 new-instance v1, Ljavax/crypto/spec/SecretKeySpec;
 const-string v2, "AES"
 invoke-direct {v1, v0, v2}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
 new-instance v2, Ljavax/crypto/spec/IvParameterSpec;
 const-string v0, "fedcba9876543210"
 invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B
 move-result-object v0
 invoke-direct {v2, v0}, Ljavax/crypto/spec/IvParameterSpec;-><init>([B)V
 const-string v3, "AES/CBC/PKCS5Padding"
 invoke-static {v3}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
 move-result-object v3
 const/4 v4, 2
 invoke-virtual {v3, v4, v1, v2}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V
 const/4 v4, 2
 invoke-static {p0, v4}, Landroid/util/Base64;->decode(Ljava/lang/String;I)[B
 move-result-object v4
 invoke-virtual {v3, v4}, Ljavax/crypto/Cipher;->doFinal([B)[B
 move-result-object v4
 new-instance v0, Ljava/lang/String;
 invoke-direct {v0, v4}, Ljava/lang/String;-><init>([B)V
 return-object v0
.end method
`

func TestStaticXORAssetsSecondaryCryptoRequiresActualConsumer(t *testing.T) {
	plain := []byte("<!doctype html><html><body>accessibility help</body></html>")
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	block, err := aes.NewCipher([]byte("0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, []byte("fedcba9876543210")).CryptBlocks(ciphertext, padded)
	asset := staticXORTestEncode([]byte(base64.StdEncoding.EncodeToString(ciphertext)))
	for _, variant := range []struct {
		name, consumer, loaderReturn string
		decoded                      bool
	}{
		{"exact", "invoke-static {v0}, Lasset/Codec;->decrypt(Ljava/lang/String;)Ljava/lang/String;\n move-result-object v0", "", true},
		{"wrong argument", "const-string v1, \"unrelated\"\n invoke-static {v1}, Lasset/Codec;->decrypt(Ljava/lang/String;)Ljava/lang/String;\n move-result-object v0", "", false},
		{"overwritten", "const-string v0, \"unrelated\"\n invoke-static {v0}, Lasset/Codec;->decrypt(Ljava/lang/String;)Ljava/lang/String;\n move-result-object v0", "", false},
		{"wide high-word overwrite", "move-object v1, v0\n const-wide/16 v0, 0\n invoke-static {v1}, Lasset/Codec;->decrypt(Ljava/lang/String;)Ljava/lang/String;\n move-result-object v0", "", false},
		{"join", "if-eqz v0, :join\n :join\n invoke-static {v0}, Lasset/Codec;->decrypt(Ljava/lang/String;)Ljava/lang/String;\n move-result-object v0", "", false},
		{"loader returns constant", "invoke-static {v0}, Lasset/Codec;->decrypt(Ljava/lang/String;)Ljava/lang/String;\n move-result-object v0", "const-string v2, \"unrelated\"\n return-object v2", false},
		{"loader changes decoded string", "invoke-static {v0}, Lasset/Codec;->decrypt(Ljava/lang/String;)Ljava/lang/String;\n move-result-object v0", "invoke-virtual {v2}, Ljava/lang/String;->toUpperCase()Ljava/lang/String;\n move-result-object v2\n return-object v2", false},
		{"loader alternate return", "invoke-static {v0}, Lasset/Codec;->decrypt(Ljava/lang/String;)Ljava/lang/String;\n move-result-object v0", "if-eqz p0, :return_decoded\n const-string v2, \"unrelated\"\n :return_decoded\n return-object v2", false},
		{"loader changes helper bytes", "invoke-static {v0}, Lasset/Codec;->decrypt(Ljava/lang/String;)Ljava/lang/String;\n move-result-object v0", "mutated-byte-input", false},
		{"loader aliases exact return", "invoke-static {v0}, Lasset/Codec;->decrypt(Ljava/lang/String;)Ljava/lang/String;\n move-result-object v0", "move-object v3, v2\n goto :return_decoded\n :return_decoded\n return-object v3", true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			text := strings.Replace(staticXORTestSmali, "move-result-object v0\n return-void", "move-result-object v0\n "+variant.consumer+"\n return-void", 1) + staticXORTestAES
			if variant.loaderReturn == "mutated-byte-input" {
				text = strings.Replace(text, "new-instance v2, Ljava/lang/String;", "const/4 v3, 0\n aput-byte v3, v1, v3\n new-instance v2, Ljava/lang/String;", 1)
			} else if variant.loaderReturn != "" {
				text = strings.Replace(text, "return-object v2\n.end method\n.method public static consumer", variant.loaderReturn+"\n.end method\n.method public static consumer", 1)
			}
			index := staticXORTestIndex(t, text)
			found := recoverStaticXORAssets(context.Background(), index, map[string][]byte{"document.conf": asset})
			if len(found) != 1 {
				t.Fatalf("expected one classified asset: %+v", found)
			}
			if variant.decoded {
				if found[0].Kind != "html" || !bytes.Equal(found[0].Data, plain) || !strings.Contains(found[0].Proof, "actual consumer argument") {
					t.Fatalf("consumer-proven AES layer was not recovered: %+v", found[0])
				}
			} else if found[0].Kind != "base64" || strings.Contains(found[0].Proof, "actual consumer argument") {
				t.Fatalf("unbound crypto call decoded asset: %+v", found[0])
			}
		})
	}
}

func TestStaticXORAssetsExternalFixture(t *testing.T) {
	dexPath := os.Getenv("MEGA_TEST_XOR_DEX")
	assetDir := os.Getenv("MEGA_TEST_XOR_ASSETS")
	if dexPath == "" || assetDir == "" {
		t.Skip("set MEGA_TEST_XOR_DEX and MEGA_TEST_XOR_ASSETS to local inert fixtures")
	}
	paths := []string{dexPath}
	if stat, err := os.Stat(dexPath); err == nil && stat.IsDir() {
		paths, err = filepath.Glob(filepath.Join(dexPath, "*.dex"))
		if err != nil || len(paths) == 0 || len(paths) > 32 {
			t.Fatalf("invalid fixture DEX inventory: %v", err)
		}
	}
	var index *embeddedCodeIndex
	var bundles []*apkloader.OwnedDEXBundle
	for _, file := range paths {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		next, err := newEmbeddedDEXIndex(context.Background(), data, filepath.Base(file), true)
		if err != nil {
			t.Fatal(err)
		}
		bundles = append(bundles, next.bundle)
		if index == nil {
			index = next
		} else {
			index.classes = append(index.classes, next.classes...)
		}
	}
	merged := mergeEmbeddedStaticBundles(context.Background(), bundles)
	index.bundle.Resolver, index.bundle.Statics = merged.Resolver, merged.Statics
	helpers := staticXORHelpers(index)
	t.Logf("classes=%d methods=%d statics=%d helpers=%v", len(index.classes), merged.Resolver.Len(), merged.Statics.Len(), helpers)
	loaders := staticXORLoaders(context.Background(), index, helpers)
	for _, loader := range loaders {
		t.Logf("loader=%s nameWord=%d keyBytes=%d", loader.descriptor, loader.nameWord, len(loader.key))
	}
	assets := make(map[string][]byte)
	err := filepath.WalkDir(assetDir, func(file string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		name, _ := filepath.Rel(assetDir, file)
		data, err := os.ReadFile(file)
		assets[filepath.ToSlash(name)] = data
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	recovered := recoverStaticXORAssets(context.Background(), index, assets)
	if len(recovered) == 0 {
		t.Fatal("fixture produced no recovered assets")
	}
	for _, asset := range recovered {
		t.Logf("%s %s bytes=%d %s", asset.Name, asset.Kind, len(asset.Data), asset.Proof)
	}
}
