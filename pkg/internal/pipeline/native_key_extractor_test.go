package pipeline

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"strings"
	"testing"
)

// encryptHeaderPrefixed builds the layout of a banking dropper's
// assets/config.db: a header of headerLen bytes, then the IV, then the CBC
// ciphertext. encryptDecryptorTestData only builds the IV-first layout.
func encryptHeaderPrefixed(t *testing.T, plain, key []byte, headerLen int) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	padding := aes.BlockSize - len(plain)%aes.BlockSize
	padded := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(padding)}, padding)...)
	out := make([]byte, headerLen+aes.BlockSize+len(padded))
	for i := 0; i < headerLen+aes.BlockSize; i++ {
		out[i] = byte(0xa0 + i)
	}
	cipher.NewCBCEncrypter(block, out[headerLen:headerLen+aes.BlockSize]).CryptBlocks(out[headerLen+aes.BlockSize:], padded)
	return out
}

func TestCBCHeaderSizes(t *testing.T) {
	cases := map[int][]int{
		17:      nil,
		32:      nil,
		48:      {0, 16},
		4096:    {0, 16, 32},
		33:      {1},
		9623144: {8, 24, 40}, // assets/config.db: an 8-byte header precedes the IV
	}
	for n, want := range cases {
		if got := cbcHeaderSizes(n); len(got) != len(want) || (len(want) > 0 && !bytes.Equal(intsToBytes(got), intsToBytes(want))) {
			t.Fatalf("cbcHeaderSizes(%d) = %v, want %v", n, got, want)
		}
	}
}

func intsToBytes(values []int) []byte {
	out := make([]byte, len(values))
	for i, v := range values {
		out[i] = byte(v)
	}
	return out
}

func TestProbeAndDecryptHeaderPrefixedIV(t *testing.T) {
	first := embeddedTestDEX()
	second := append([]byte(nil), first...)
	second[len(second)-1] ^= 1
	embeddedResealTestDEX(second)
	container := mdxTestContainer(first, second)
	key := bytes.Repeat([]byte{0x5a}, 32)

	for _, headerLen := range []int{0, 8, 24, 40} {
		encoded := encryptHeaderPrefixed(t, container, key, headerLen)
		plain, kind, why := probeAndDecrypt(key, "AES/CBC/PKCS5Padding", encoded, nil)
		if !bytes.Equal(plain, container) || kind == "" {
			t.Fatalf("header %d: container rejected: %s", headerLen, why)
		}
		// The IV-first reading of a header-prefixed asset is misaligned and
		// must not be decrypted by accident either.
		wrong := bytes.Repeat([]byte{0x5b}, 32)
		if plain, _, _ := probeAndDecrypt(wrong, "AES/CBC/PKCS5Padding", encoded, nil); plain != nil {
			t.Fatalf("header %d: wrong key accepted", headerLen)
		}
	}
}

func TestCBCScreenMatchesFirstBlock(t *testing.T) {
	container := mdxTestContainer(embeddedTestDEX(), embeddedTestDEX())
	key := bytes.Repeat([]byte{0x11}, 32)
	encoded := encryptHeaderPrefixed(t, container, key, 8)

	right, _ := aes.NewCipher(key)
	if !cbcScreen(right, encoded, nil) {
		t.Fatal("correct key screened out")
	}
	wrong, _ := aes.NewCipher(bytes.Repeat([]byte{0x12}, 32))
	if cbcScreen(wrong, encoded, nil) {
		t.Fatal("wrong key passed the screen")
	}
	// The screen reads only the leading block: truncating the asset right
	// after it must not change the verdict.
	if !cbcScreen(right, encoded[:8+aes.BlockSize+aes.BlockSize], nil) {
		t.Fatal("one block after the IV does not screen in")
	}
	// An asset too short to hold a block after the IV under any admissible
	// header cannot be screened.
	if cbcScreen(right, encoded[:8+aes.BlockSize+8], nil) {
		t.Fatal("asset without a full block after the IV screened in")
	}
	if cbcMagicAt([]byte("junk")) {
		t.Fatal("junk matched a container magic")
	}
	if !cbcMagicAt([]byte{0, 0, 0, 0, 'P', 'K', 3, 4}) {
		t.Fatal("ZIP behind a 4-byte length prefix not matched")
	}
}

func TestTryConcatenatedHalvesRecoversSplitKey(t *testing.T) {
	container := mdxTestContainer(embeddedTestDEX(), embeddedTestDEX())
	// Halves are stored 0x70 bytes apart, as in libcsync.so getAesKey.
	first := bytes.Repeat([]byte{0x4a}, 16)
	second := bytes.Repeat([]byte{0xf4}, 16)
	key := append(append([]byte(nil), first...), second...)
	encoded := encryptHeaderPrefixed(t, container, key, 8)

	windows := []nativeKeyCandidate{
		// The second half of the key sits at the lower address, so the first
		// concatenation order tried is wrong and the reverse must recover it.
		{key: first, source: "lib/arm64-v8a/libcsync.so:.rodata", offset: 0x14680},
		{key: second, source: "lib/arm64-v8a/libcsync.so:.rodata", offset: 0x14610},
		// A decoy beyond the pairing span, and one in another library: neither
		// may be paired with the real halves.
		{key: bytes.Repeat([]byte{0x01}, 16), source: "lib/arm64-v8a/libcsync.so:.rodata", offset: 0x14610 + nativeKeyPairSpan + 4},
		{key: bytes.Repeat([]byte{0x02}, 16), source: "lib/x86_64/libcsync.so:.rodata", offset: 0x14680},
		// Windows of other sizes are never treated as halves.
		{key: bytes.Repeat([]byte{0x03}, 32), source: "lib/arm64-v8a/libcsync.so:.rodata", offset: 0x14620},
	}
	screens := 0
	screen := func(candidate []byte) bool {
		screens++
		block, err := aes.NewCipher(candidate)
		return err == nil && cbcScreen(block, encoded, nil)
	}
	accepted := ""
	accept := func(candidate []byte, derivation string) []embeddedCodePayload {
		if !bytes.Equal(candidate, key) {
			t.Fatalf("accepted a key that is not the concatenation of the two halves: %x", candidate)
		}
		accepted = derivation
		return []embeddedCodePayload{{data: container}}
	}
	if got := tryConcatenatedHalves(windows, screen, accept); len(got) != 1 {
		t.Fatal("split key not recovered")
	}
	if !strings.Contains(accepted, "0x14610") || !strings.Contains(accepted, "0x14680") {
		t.Fatalf("derivation lacks the half offsets: %s", accepted)
	}
	// Each admissible pair is screened in both orders; with the decoy window
	// past the span only the real pair remains.
	if screens != 2 {
		t.Fatalf("screens = %d, want 2 (both orders of the one admissible pair)", screens)
	}

	// Without the real halves nothing is accepted.
	screen = func([]byte) bool { return false }
	if tryConcatenatedHalves(windows[2:], screen, accept) != nil {
		t.Fatal("payload recovered without the key halves")
	}
}
