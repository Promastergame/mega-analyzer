package pipeline

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func embeddedTestDEX() []byte {
	data := make([]byte, 512)
	copy(data, []byte("dex\n035\x00"))
	for i := 112; i < len(data); i++ {
		data[i] = byte(i*37 + i/7)
	}
	binary.LittleEndian.PutUint32(data[32:36], uint32(len(data)))
	binary.LittleEndian.PutUint32(data[36:40], 112)
	binary.LittleEndian.PutUint32(data[40:44], 0x12345678)
	embeddedResealTestDEX(data)
	return data
}

func embeddedResealTestDEX(data []byte) {
	binary.LittleEndian.PutUint32(data[32:36], uint32(len(data)))
	sig := sha1.Sum(data[32:])
	copy(data[12:32], sig[:])
	binary.LittleEndian.PutUint32(data[8:12], adler32.Checksum(data[12:]))
}

func embeddedTestContainer(dex []byte) []byte {
	container := make([]byte, 8)
	binary.BigEndian.PutUint32(container[:4], 1)
	binary.BigEndian.PutUint32(container[4:8], uint32(len(dex)))
	return append(container, dex...)
}

func embeddedTestChunks(dex []byte, step byte) []embeddedCodeClass {
	container := embeddedTestContainer(dex)
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	_, _ = zw.Write(container)
	_ = zw.Close()
	wrapped := make([]byte, 4)
	binary.BigEndian.PutUint32(wrapped, uint32(len(container)))
	wrapped = append(wrapped, compressed.Bytes()...)
	var classes []embeddedCodeClass
	cut := len(wrapped) / 2
	for number, bounds := range [][2]int{{0, cut}, {cut, len(wrapped)}} {
		key := []byte{17, 33, 21, 97, 1, 39, 25, 9, 17, 22, 15, 47, 27, 38, 71, 24}
		state := append([]byte(nil), key...)
		encoded := make([]byte, bounds[1]-bounds[0])
		for i, value := range wrapped[bounds[0]:bounds[1]] {
			encoded[i] = value ^ state[i%len(state)]
			state[i%len(state)] = (state[i%len(state)] ^ value) + step
		}
		var body strings.Builder
		fmt.Fprintf(&body, `const/16 v0, %d
new-array v0, v0, [B
fill-array-data v0, :data
const/16 v1, 16
new-array v1, v1, [B
fill-array-data v1, :key
const/4 v2, 0
:loop
array-length v3, v0
if-ge v2, v3, :done
aget-byte v4, v0, v2
and-int/lit8 v5, v2, 15
aget-byte v3, v1, v5
xor-int/2addr v4, v3
xor-int/2addr v3, v4
add-int/lit8 v3, v3, %d
aput-byte v3, v1, v5
const v3, %d
add-int v3, v3, v2
aput-byte v4, v7, v3
add-int/lit8 v2, v2, 1
goto :loop
:done
return-object v7
:data
.array-data 1
`, len(encoded), int8(step), bounds[0])
		for _, v := range encoded {
			fmt.Fprintf(&body, "0x%02x\n", v)
		}
		body.WriteString(".end array-data\n:key\n.array-data 1\n")
		for _, v := range key {
			fmt.Fprintf(&body, "0x%02x\n", v)
		}
		body.WriteString(".end array-data\n")
		classes = append(classes, embeddedCodeClass{
			path:  fmt.Sprintf("renamed/%d.smali", number),
			ir:    []byte("Ldalvik/system/InMemoryDexClassLoader; Ljava/util/zip/Inflater;"),
			class: &types.SmaliClass{Name: fmt.Sprintf("renamed.C%d", number), Methods: []types.SmaliMethod{{Name: "arbitrary", Params: "Landroid/content/Context;[B", ReturnType: "[B", Registers: 8, Body: strings.Split(body.String(), "\n")}}},
		})
	}
	return classes
}

func TestEmbeddedFeedbackDEXReconstruction(t *testing.T) {
	for _, step := range []byte{21, 7, 253} {
		t.Run(fmt.Sprint(step), func(t *testing.T) {
			dex := embeddedTestDEX()
			payloads, candidate, err := recoverEmbeddedFeedbackDEX(embeddedTestChunks(dex, step))
			if err != nil || !candidate || len(payloads) != 1 || !bytes.Equal(payloads[0].data, dex) {
				t.Fatalf("recovery failed: candidate=%v count=%d error=%v", candidate, len(payloads), err)
			}
		})
	}
}

func TestEmbeddedFeedbackDEXRejectsCorruptionAndMissingChunks(t *testing.T) {
	dex := embeddedTestDEX()
	dex[len(dex)-1] ^= 1
	if payloads, _, err := recoverEmbeddedFeedbackDEX(embeddedTestChunks(dex, 21)); err == nil || len(payloads) != 0 {
		t.Fatalf("checksum-corrupt DEX accepted: %v", err)
	}
	classes := embeddedTestChunks(embeddedTestDEX(), 21)
	for i, line := range classes[1].class.Methods[0].Body {
		if strings.HasPrefix(line, "const v3, ") {
			classes[1].class.Methods[0].Body[i] = "const v3, 9999"
		}
	}
	if payloads, _, err := recoverEmbeddedFeedbackDEX(classes); err == nil || len(payloads) != 0 {
		t.Fatalf("gap accepted: %v", err)
	}
}

func TestEmbeddedFeedbackDEXRequiresLoaderAndCipherOperations(t *testing.T) {
	classes := embeddedTestChunks(embeddedTestDEX(), 21)
	for i := range classes {
		classes[i].ir = []byte("ordinary binary arrays")
	}
	if payloads, candidate, err := recoverEmbeddedFeedbackDEX(classes); err != nil || candidate || len(payloads) != 0 {
		t.Fatal("ordinary array resources classified as embedded DEX")
	}
	classes = embeddedTestChunks(embeddedTestDEX(), 21)
	for ci := range classes {
		for i, line := range classes[ci].class.Methods[0].Body {
			if strings.HasPrefix(line, "xor-int") {
				classes[ci].class.Methods[0].Body[i] = "nop"
			}
		}
	}
	if payloads, _, _ := recoverEmbeddedFeedbackDEX(classes); len(payloads) != 0 {
		t.Fatal("feedback without XOR evidence accepted")
	}
}

func TestEmbeddedDEXContainerBounds(t *testing.T) {
	valid := embeddedTestContainer(embeddedTestDEX())
	for _, data := range [][]byte{valid[:7], append(append([]byte(nil), valid...), 1), {0, 0, 0, 33, 0, 0, 0, 0}} {
		if _, err := splitEmbeddedDEXContainer(data); err == nil {
			t.Fatal("malformed DEX container accepted")
		}
	}
}
