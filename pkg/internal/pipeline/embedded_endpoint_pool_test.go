package pipeline

import (
	"context"
	"encoding/hex"
	"fmt"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
	"slices"
	"strings"
	"testing"
)

func TestDecodeEmbeddedEndpointPool(t *testing.T) {
	const key = "test-key"
	encode := func(value string) string {
		data := []byte(value)
		for i := range data {
			position := i % len(key)
			data[i] ^= key[position] ^ key[len(key)-1-position]
		}
		return hex.EncodeToString(data)
	}
	if got := embeddedEndpointPool(decodeEmbeddedXORString(encode("a.example.org:8080*b.example.org:443*"), key)); !slices.Equal(got, []string{"a.example.org:8080", "b.example.org:443"}) {
		t.Fatalf("unexpected endpoint pool: %v", got)
	}
	for _, value := range []string{"a.example.org:8080", "a.example.org:8080*b.example.org:65536", "a.example.org:8080*invalid host:443"} {
		if got := embeddedEndpointPool(value); len(got) != 0 {
			t.Fatalf("accepted invalid pool %q: %v", value, got)
		}
	}
}

func endpointDecodedFixture(t *testing.T, values ...string) (*types.FileAnalysis, map[string]string) {
	t.Helper()
	const key = "test-key"
	var body strings.Builder
	body.WriteString(".class public Lapp/EndpointConfig;\n.super Ljava/lang/Object;\n.method public static load()V\n.locals 2\n")
	for _, value := range values {
		encoded := []byte(value)
		for i := range encoded {
			position := i % len(key)
			encoded[i] ^= key[position] ^ key[len(key)-1-position]
		}
		fmt.Fprintf(&body, "const-string v0, %q\ninvoke-static {v0}, Lapp/Decoder;->decode(Ljava/lang/String;)Ljava/lang/String;\nmove-result-object v1\n", hex.EncodeToString(encoded))
	}
	body.WriteString("return-void\n.end method\n")
	class := parseCryptoFixture(t, body.String())
	file := &types.FileAnalysis{Path: "recovered_code/test.dex#code/app/EndpointConfig.smali", Type: types.FileTypeDex, IsAppCode: true, SmaliClass: class}
	call := class.Methods[0].Invokes[0]
	return file, map[string]string{devicePostMethodID(call.Class, call.Method, call.Params, call.ReturnType): key}
}

type endpointRecoveryObserver struct {
	expected string
	seen     bool
}

func (d *endpointRecoveryObserver) Name() string { return "test_endpoint_recovery_observer" }
func (d *endpointRecoveryObserver) Detect(ctx *FileDetectContext, _ *types.FileAnalysis) {
	d.seen = d.seen || strings.Contains(string(ctx.Content), d.expected)
}

func TestEndpointDecoderPlaintextReachesRulesAndNetworkInventory(t *testing.T) {
	const plaintext = "https://controller.example.es:8443/api/pull"
	p := newDeobfTestPipeline(t)
	observer := &endpointRecoveryObserver{expected: plaintext}
	p.RegisterDetector(observer)
	file, decoders := endpointDecodedFixture(t, plaintext)
	p.result = types.NewAnalysisResult("")
	job := FileJob{Path: file.Path, RelPath: file.Path, Type: types.FileTypeSmali}
	p.recordAndRescanEmbeddedEndpointPools(context.Background(), file, file.SmaliClass, decoders, job)
	if !slices.Contains(file.RecoveredStrings, plaintext) || p.result.CodeRecovery.DecodedStrings != 1 {
		t.Fatalf("counter without plaintext: %v / %+v", file.RecoveredStrings, p.result.CodeRecovery)
	}
	proof := recoveredEndpointStringSource(file, plaintext)
	if proof == nil || proof.SourceLine == 0 || !strings.Contains(proof.SourceMethod, "->load(") || proof.Metadata["decoder"] == "" {
		t.Fatalf("missing decryption provenance: %+v", proof)
	}
	if file.Deobfuscation == nil || file.Deobfuscation.RecoveredStrings != 1 || len(file.Deobfuscation.Methods) == 0 {
		t.Fatalf("missing plaintext summary: %+v", file.Deobfuscation)
	}
	ctx := buildFileContext(file, nil)
	source, ok := ctx.Sources["string"][plaintext]
	if !ok || source.File != file.Path || source.Line != proof.SourceLine || source.Method != "load" {
		t.Fatalf("plaintext not fed into source-based rules: %+v", source)
	}
	// A static HTTPS constant need not be a vulnerability. It must still
	// reach registered detectors and the artifact/network inventory chain.
	if !observer.seen {
		t.Fatal("new plaintext never reached registered detectors")
	}
	locatedURL := false
	for _, artifact := range file.RecoveredArtifacts {
		if artifact.Kind == "url" && artifact.SourceLine == proof.SourceLine && artifact.SourceProofID == proof.ID {
			locatedURL = true
		}
	}
	if !locatedURL {
		t.Fatal("recovered URL lost the decoder source line/proof")
	}

	p.result.Files[file.Path] = file
	view := report.NewViewBuilder(p.result, report.MarkdownOptions{}).Build()
	foundHost := false
	for _, indicator := range view.NetworkIndicators {
		if indicator.Value == "controller.example.es" && indicator.Recovered {
			foundHost = true
		}
	}
	if !foundHost {
		t.Fatalf("recovered plaintext never reached network inventory: %+v", view.NetworkIndicators)
	}
	before := len(file.Matches)
	p.recordAndRescanEmbeddedEndpointPools(context.Background(), file, file.SmaliClass, decoders, job)
	if p.result.CodeRecovery.DecodedStrings != 1 || len(file.Matches) != before {
		t.Fatal("repeated recovery inflated counters or rescanned old strings")
	}
}

func TestEndpointDecoderPublishesFragmentsAndPoolWithoutInventedURL(t *testing.T) {
	const pool = "a.example.es:8080*b.example.es:443*"
	file, decoders := endpointDecodedFixture(t, pool, "https://", "/api/pull")
	p := newDeobfTestPipeline(t)
	p.result = types.NewAnalysisResult("")
	p.recordAndRescanEmbeddedEndpointPools(context.Background(), file, file.SmaliClass, decoders, FileJob{Path: file.Path, RelPath: file.Path, Type: types.FileTypeSmali})
	if len(file.RecoveredStrings) != 3 || p.result.CodeRecovery.DecodedStrings != 3 {
		t.Fatalf("decoded fragments disappeared: %q / %+v", file.RecoveredStrings, p.result.CodeRecovery)
	}
	for _, value := range file.RecoveredStrings {
		if strings.Contains(value, "{host") || strings.HasPrefix(value, "https://a.") || strings.HasPrefix(value, "https://b.") {
			t.Fatalf("invented endpoint published as decoded plaintext: %q", value)
		}
	}
	candidates := 0
	for _, item := range file.RecoveredArtifacts {
		if item.Kind == "endpoint_config_candidate" {
			candidates++
		}
	}
	if candidates != 2 {
		t.Fatalf("validated pool candidates disappeared: %+v", file.RecoveredArtifacts)
	}
}

func TestEndpointDecoderRejectsUnrecognizedOrBinaryPlaintext(t *testing.T) {
	file, decoders := endpointDecodedFixture(t, "ordinary setting", "https://controller.example.es/\x00binary")
	p := newDeobfTestPipeline(t)
	p.result = types.NewAnalysisResult("")
	p.recordEmbeddedEndpointPools(file, file.SmaliClass, decoders)
	if len(file.RecoveredStrings) != 0 || p.result.CodeRecovery != nil {
		t.Fatalf("unknown plaintext counted as recovered endpoint: %q", file.RecoveredStrings)
	}
}
