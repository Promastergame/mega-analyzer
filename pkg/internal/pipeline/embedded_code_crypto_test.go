package pipeline

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func embeddedTestAESClass() embeddedCodeClass {
	body := `const-string v0, "alpha"
const-string v1, "beta"
const-string v2, "UTF-8"
invoke-virtual {v0, v2}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B
move-result-object v3
invoke-virtual {v1, v2}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B
move-result-object v4
const-string v5, "SHA-256"
invoke-static {v5}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
move-result-object v6
invoke-virtual {v6, v3}, Ljava/security/MessageDigest;->update([B)V
invoke-virtual {v6, v4}, Ljava/security/MessageDigest;->update([B)V
invoke-virtual {v6}, Ljava/security/MessageDigest;->digest()[B
move-result-object v7
invoke-static {v5}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;
move-result-object v6
invoke-virtual {v6, v4}, Ljava/security/MessageDigest;->update([B)V
invoke-virtual {v6, v3}, Ljava/security/MessageDigest;->update([B)V
invoke-virtual {v6}, Ljava/security/MessageDigest;->digest()[B
move-result-object v8
const/4 v9, 0
const/16 v10, 16
invoke-static {v8, v9, v10}, Ljava/util/Arrays;->copyOfRange([BII)[B
move-result-object v8
new-instance v11, Ljavax/crypto/spec/SecretKeySpec;
const-string v12, "AES"
invoke-direct {v11, v7, v12}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V
new-instance v13, Ljavax/crypto/spec/IvParameterSpec;
invoke-direct {v13, v8}, Ljavax/crypto/spec/IvParameterSpec;-><init>([B)V
const-string v14, "AES/CBC/PKCS5Padding"
invoke-static {v14}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
move-result-object v15
const/4 v9, 2
invoke-virtual {v15, v9, v11, v13}, Ljavax/crypto/Cipher;->init(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V`
	return embeddedCodeClass{path: "smali/test/UnrelatedName.smali", ir: []byte(body), class: &types.SmaliClass{Name: "test.UnrelatedName", Methods: []types.SmaliMethod{{Name: "setup", Body: strings.Split(body, "\n")}}}}
}

func encryptEmbeddedTestCBC(t *testing.T, data, key, iv []byte, pad bool) []byte {
	t.Helper()
	plain := append([]byte(nil), data...)
	if pad {
		padding := aes.BlockSize - len(plain)%aes.BlockSize
		plain = append(plain, bytes.Repeat([]byte{byte(padding)}, padding)...)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, plain)
	return out
}

func TestEmbeddedAESConstantParametersAndAssetRecovery(t *testing.T) {
	unit := embeddedTestAESClass()
	key, ivHash := sha256.Sum256([]byte("alphabeta")), sha256.Sum256([]byte("betaalpha"))
	materials := embeddedAESParameters(unit)
	if len(materials) != 1 || !bytes.Equal(materials[0].key, key[:]) || !bytes.Equal(materials[0].iv, ivHash[:16]) {
		t.Fatalf("constant SHA-256 key/IV tracking failed: %+v", materials)
	}
	dex := embeddedTestDEX()
	assets := map[string][]byte{"assets/random.bin": encryptEmbeddedTestCBC(t, dex, key[:], ivHash[:16], true)}
	payloads := embeddedCipherAssets([]embeddedCodeClass{unit}, assets)
	if len(payloads) != 1 || payloads[0].kind != "dex" || !bytes.Equal(payloads[0].data, dex) {
		t.Fatal("valid encrypted DEX not recovered")
	}
	dex[len(dex)-1] ^= 1
	assets["assets/random.bin"] = encryptEmbeddedTestCBC(t, dex, key[:], ivHash[:16], true)
	if payloads := embeddedCipherAssets([]embeddedCodeClass{unit}, assets); len(payloads) != 0 {
		t.Fatal("checksum-corrupt plaintext accepted")
	}
}

func TestEmbeddedAESAbstainsOnUnknownMutationAndControlFlow(t *testing.T) {
	for _, interruption := range []string{
		"invoke-static {v7}, Ltest/Unknown;->mutate([B)V",
		"move-object v16, v7\ninvoke-static {v16}, Ltest/Unknown;->mutate([B)V",
		"sget-object v7, Ltest/Unknown;->value:[B",
		"if-eqz v0, :else\n:else",
	} {
		unit := embeddedTestAESClass()
		body := strings.Replace(string(unit.ir), "new-instance v11", interruption+"\nnew-instance v11", 1)
		unit.class.Methods[0].Body = strings.Split(body, "\n")
		if len(embeddedAESParameters(unit)) != 0 {
			t.Fatalf("unproven AES key admitted after %q", interruption)
		}
	}
}

func TestEmbeddedCBCRejectsInvalidPaddingAndLengths(t *testing.T) {
	key, iv := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16)
	for _, plain := range [][]byte{make([]byte, 16), bytes.Repeat([]byte{17}, 16), append(bytes.Repeat([]byte{3}, 15), 2)} {
		encoded := encryptEmbeddedTestCBC(t, plain, key, iv, false)
		if _, ok := decryptEmbeddedCBC(encoded, key, iv); ok {
			t.Fatal("invalid PKCS5 padding accepted")
		}
	}
	for _, data := range [][]byte{nil, {1}, make([]byte, 17)} {
		if _, ok := decryptEmbeddedCBC(data, key, iv); ok {
			t.Fatal("invalid block length accepted")
		}
	}
	valid := encryptEmbeddedTestCBC(t, []byte("ordinary text"), key, iv, true)
	if _, ok := decryptEmbeddedCBC(valid, key[:15], iv); ok {
		t.Fatal("invalid AES key length accepted")
	}
	if _, ok := decryptEmbeddedCBC(valid, key, iv[:15]); ok {
		t.Fatal("invalid IV length accepted")
	}
	if payloads := embeddedCipherAssets([]embeddedCodeClass{embeddedTestAESClass()}, map[string][]byte{"assets/text": valid}); len(payloads) != 0 {
		t.Fatal("ordinary encrypted text classified as executable code")
	}
}
