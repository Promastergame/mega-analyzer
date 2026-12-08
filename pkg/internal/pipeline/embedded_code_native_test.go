package pipeline

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/types"
)

func embeddedTestELF() []byte {
	data := make([]byte, 512)
	copy(data, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(data[16:18], 3)
	binary.LittleEndian.PutUint16(data[18:20], 183)
	binary.LittleEndian.PutUint32(data[20:24], 1)
	binary.LittleEndian.PutUint64(data[32:40], 64)
	binary.LittleEndian.PutUint16(data[52:54], 64)
	binary.LittleEndian.PutUint16(data[54:56], 56)
	binary.LittleEndian.PutUint16(data[56:58], 1)
	binary.LittleEndian.PutUint32(data[64:68], 1)
	binary.LittleEndian.PutUint32(data[68:72], 5)
	binary.LittleEndian.PutUint64(data[96:104], uint64(len(data)))
	binary.LittleEndian.PutUint64(data[104:112], uint64(len(data)))
	binary.LittleEndian.PutUint64(data[112:120], 4096)
	for i := 120; i < len(data); i++ {
		data[i] = byte(i*73 + i/3)
	}
	return data
}

func TestEmbeddedELFRejectsMalformedExtents(t *testing.T) {
	if !validEmbeddedELF(embeddedTestELF()) {
		t.Fatal("valid ARM64 shared ELF rejected")
	}
	for _, corrupt := range []func([]byte){
		func(data []byte) { binary.LittleEndian.PutUint64(data[32:40], ^uint64(0)) },
		func(data []byte) { binary.LittleEndian.PutUint64(data[72:80], uint64(len(data))) },
		func(data []byte) { binary.LittleEndian.PutUint16(data[16:18], 2) },
		func(data []byte) {
			binary.LittleEndian.PutUint64(data[40:48], 256)
			binary.LittleEndian.PutUint16(data[58:60], 64)
			binary.LittleEndian.PutUint16(data[60:62], 1)
			binary.LittleEndian.PutUint32(data[260:264], 3)
			binary.LittleEndian.PutUint64(data[264:272], 0x800)
		},
		func(data []byte) {
			binary.LittleEndian.PutUint64(data[40:48], 256)
			binary.LittleEndian.PutUint16(data[58:60], 64)
			binary.LittleEndian.PutUint16(data[60:62], 1)
			binary.LittleEndian.PutUint32(data[260:264], 3)
			binary.LittleEndian.PutUint64(data[288:296], ^uint64(0))
		},
	} {
		data := embeddedTestELF()
		corrupt(data)
		if validEmbeddedELF(data) {
			t.Fatal("malformed ELF accepted")
		}
	}
}

func embeddedTestByteFactory(name string, data []byte) apkloader.OwnedDEXMethod {
	code := []uint16{0x0013, 32, 0x0023, 0, 0x0026, 4, 0, 0x0011, 0x0300, 1, 32, 0}
	for i := 0; i < len(data); i += 2 {
		code = append(code, uint16(data[i])|uint16(data[i+1])<<8)
	}
	return apkloader.OwnedDEXMethod{ClassName: "Ltest/Factory;", MethodName: name, ReturnType: "[B", AccessFlags: 8, RegistersSize: 1,
		CodeUnits: code, RawInsns: apkloader.DecodeMethodIR(code, nil), Code: &apkloader.CodeItem{RegistersSize: 1, InsnsSize: uint32(len(code))},
		References: apkloader.DEXReferenceSnapshot{Types: map[uint32]string{0: "[B"}}}
}

func embeddedTestNativeIndex(t *testing.T, signer []byte) (*embeddedCodeIndex, []byte) {
	t.Helper()
	mask := []byte{1, 4, 7, 10, 13, 16, 19, 22, 25, 28, 31, 34, 37, 40, 43, 46}
	image := embeddedTestELF()
	protected := append([]byte(nil), image...)
	for i := 0; i < 64; i++ {
		protected[i] ^= signer[i&31] ^ mask[i&15] ^ byte(i*39)
	}
	var compressed bytes.Buffer
	writer, err := flate.NewWriter(&compressed, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = writer.Write(protected)
	_ = writer.Close()
	var factories []apkloader.OwnedDEXMethod
	var parts [][]byte
	for number := 0; number < 4; number++ {
		part := make([]byte, 32)
		for i := range part {
			part[i] = byte(i*17 + number*31)
		}
		parts = append(parts, part)
		factories = append(factories, embeddedTestByteFactory(fmt.Sprintf("key%d", number), part))
	}
	encoded := append([]byte(nil), compressed.Bytes()...)
	for i := range encoded {
		encoded[i] ^= parts[0][i&31] ^ parts[1][i&31] ^ parts[2][i&31] ^ parts[3][i&31] ^ mask[i&15] ^ byte(i*57)
	}
	literal := strings.Repeat("X", 160)
	member := "Ltest/Decoder;->d(Ljava/lang/String;)Ljava/lang/String;"
	body := []string{fmt.Sprintf("const-string v0, %q", literal), "invoke-static {v0}, " + member}
	for _, factory := range factories {
		body = append(body, "invoke-static {}, "+factory.Descriptor())
	}
	body = append(body, "sget-object v1, Ltest/Vault;->mask:[B", "sget-object v2, Ltest/Vault;->mask:[B",
		"mul-int/lit8 v3, v3, 57", "mul-int/lit8 v3, v3, 39", "invoke-direct {v1, v2}, Ljava/util/zip/Inflater;-><init>(Z)V", "invoke-static {v0}, Ljava/lang/System;->load(Ljava/lang/String;)V")
	static := apkloader.OwnedStaticValue{Kind: apkloader.StaticArray, TypeName: "[B"}
	for _, b := range mask {
		static.Elements = append(static.Elements, apkloader.OwnedStaticValue{Kind: apkloader.StaticIntegral, Int64: int64(int8(b))})
	}
	index := &embeddedCodeIndex{source: "classes.dex", bundle: &apkloader.OwnedDEXBundle{Resolver: apkloader.NewOwnedMethodResolver(factories), Statics: apkloader.NewOwnedStaticResolver(map[string]apkloader.OwnedStaticValue{"Ltest/Vault;->mask:[B": static})},
		foldCache: map[string]embeddedFoldCacheValue{member + "\x00" + literal: {ok: true, value: base64.StdEncoding.EncodeToString(encoded)}},
		classes:   []embeddedCodeClass{{path: "smali/test/Vault.smali", class: &types.SmaliClass{Name: "test.Vault", Methods: []types.SmaliMethod{{Name: "unpack", Body: body}}}}}}
	return index, image
}

func TestEmbeddedNativeCertificateRecovery(t *testing.T) {
	signer := bytes.Repeat([]byte{71}, 32)
	index, image := embeddedTestNativeIndex(t, signer)
	payloads, candidate, err := recoverEmbeddedNative(context.Background(), index, [][]byte{signer})
	if err != nil || !candidate || len(payloads) != 1 || !bytes.Equal(payloads[0].data, image) {
		t.Fatalf("synthetic native vault not recovered: count=%d candidate=%v error=%v", len(payloads), candidate, err)
	}
	for _, signers := range [][][]byte{nil, {bytes.Repeat([]byte{72}, 32)}} {
		index, _ := embeddedTestNativeIndex(t, signer)
		if payloads, candidate, err := recoverEmbeddedNative(context.Background(), index, signers); err == nil || !candidate || len(payloads) != 0 {
			t.Fatal("native header accepted without a matching certificate key")
		}
	}
}

func TestEmbeddedLiteralStaticsInvalidateAliases(t *testing.T) {
	for _, tc := range []struct {
		tail  string
		known bool
	}{
		{"", true},
		{"const/4 v0, 2\nnew-array v0, v0, [B\nnew-instance v1, Ljava/security/SecureRandom;\ninvoke-direct {v1}, Ljava/security/SecureRandom;-><init>()V\ninvoke-virtual {v1, v0}, Ljava/security/SecureRandom;->nextBytes([B)V", true},
		{"move-object v1, v0\naput-byte v2, v1, v2", false},
		{"sget-object v1, Ltest/Vault;->mask:[B\naput-byte v2, v1, v2", false},
		{"invoke-static {}, Ltest/Unknown;->mutate()V", false},
		{"if-eqz v1, :done\n:done", false},
		{"sput-object v3, Ltest/Vault;->mask:[B", false},
	} {
		body := "const/4 v0, 2\nnew-array v0, v0, [B\nfill-array-data v0, :data\nsput-object v0, Ltest/Vault;->mask:[B\n" + tc.tail + "\nreturn-void\n:data\n.array-data 1\n255\n1\n.end array-data"
		classes := []embeddedCodeClass{{class: &types.SmaliClass{Name: "test.Vault", Methods: []types.SmaliMethod{{Name: "<clinit>", Body: strings.Split(body, "\n")}}}}}
		value, known := embeddedLiteralStatics(classes)["Ltest/Vault;->mask:[B"]
		if known != tc.known || (known && value.Elements[0].Int64 != -1) {
			t.Errorf("literal snapshot after %q = %+v / %v; want known=%v", tc.tail, value, known, tc.known)
		}
	}
}

func TestEmbeddedOrdinaryNativeLibraryDoesNotImplyMalware(t *testing.T) {
	p := &Pipeline{config: &config.Config{}, result: types.NewAnalysisResult("test.apk"), stats: NewPipelineStats()}
	p.scanEmbeddedNative(embeddedCodePayload{kind: "elf", data: embeddedTestELF(), source: "lib/arm64-v8a/libordinary.so"})
	if len(p.result.MachineCodeReports) != 1 {
		t.Fatal("ordinary native library not scanned")
	}
	for _, file := range p.result.Files {
		for _, match := range file.Matches {
			if match.Metadata["finding_kind"] == "malware" {
				t.Fatalf("ordinary native library classified as malware: %+v", match)
			}
		}
	}
}
