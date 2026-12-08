package pipeline

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

type metadataConfigDetectorProbe struct{ seen bool }

func (d *metadataConfigDetectorProbe) Name() string { return "metadata-config-test-probe" }
func (d *metadataConfigDetectorProbe) Detect(ctx *FileDetectContext, _ *types.FileAnalysis) {
	d.seen = ctx.FileType == types.FileTypeJSON && bytes.Contains(ctx.Content, []byte("https://recovered.example/support"))
}

func TestMetadataAssetsReachOrdinaryScanningBeforeDEX(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	const meta = `{"xor_key":"00112233445566778899aabbccddeeff","salt":"0123456789abcdef","mapping":{"server_config.json":"0.bt"}}`
	const plaintext = `{"serverUrl":"ENC:opaque-endpoint","helpUrl":"https://recovered.example/support","normal":"ordinary settings"}`
	key, _ := hex.DecodeString("00112233445566778899aabbccddeeff0123456789abcdef")
	header, _ := hex.DecodeString("5a4d32360123456789abcdef0000000000000000")
	for i := range plaintext {
		header = append(header, plaintext[i]^key[i%len(key)])
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "zm26_meta.json"), []byte(meta), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "assets", "0.bt"), header, 0600); err != nil {
		t.Fatal(err)
	}
	p := newDeobfTestPipeline(t)
	p.config.OutputDir = t.TempDir()
	probe := &metadataConfigDetectorProbe{}
	p.RegisterDetector(probe)
	p.result = types.NewAnalysisResult(root)
	p.recoverMetadataAssets(context.Background(), root)
	file := p.result.Files["assets/0.bt!/server_config.json"]
	if file == nil || len(file.RecoveredStrings) != 3 {
		t.Fatalf("decoded config did not enter file/rule corpus: %+v", file)
	}
	context := buildFileContext(file, nil)
	foundURL := false
	for _, value := range context.Strings {
		foundURL = foundURL || value == "https://recovered.example/support"
	}
	if !foundURL || !probe.seen {
		t.Fatalf("ordinary rules/detectors did not receive recovered plaintext: %+v", file)
	}
	foundNetwork := false
	for _, artifact := range file.RecoveredArtifacts {
		foundNetwork = foundNetwork || artifact.Kind == "url" && artifact.Preview == "https://recovered.example/support"
	}
	if !foundNetwork {
		t.Fatal("decoded URL was not classified into network inventory")
	}
	if p.result.CodeRecovery == nil || len(p.result.CodeRecovery.Artifacts) != 1 || p.result.CodeRecovery.Artifacts[0].Kind != "json" || p.result.CodeRecovery.DEXPayloads != 0 || p.result.CodeRecovery.ConfigPayloads != 1 {
		t.Fatalf("config recovery is missing or falsely counted as code: %+v", p.result.CodeRecovery)
	}
	issues := p.result.CodeRecovery.Issues
	if len(issues) != 1 || !strings.Contains(issues[0].Reason, "inner encryption remains unresolved") {
		t.Fatalf("opaque ENC field silently became an attributed endpoint: %+v", issues)
	}
	for _, finding := range p.result.ArtifactFindings {
		if finding.Severity != types.SeverityInfo {
			t.Fatalf("encryption inventory gained malware severity: %+v", finding)
		}
	}
}

func TestMetadataConfigURLFieldProvenance(t *testing.T) {
	refs := metadataConfigNetworkReferences([]byte(`{"serverUrl":"ws://198.51.100.42:8889","webUrl":"https://official.example/product","settings":{"support_url":"https://help.example/help"},"ordinary":"https://unknown.example/","encrypted":"ENC:opaque"}`))
	if len(refs) != 4 {
		t.Fatalf("URL evidence lost/polluted: %+v", refs)
	}
	roles := map[string]types.NetworkReference{}
	for _, ref := range refs {
		roles[ref.URL] = ref
		if !ref.Recovered || !strings.HasPrefix(ref.Source, "Decoded JSON field $.") {
			t.Fatalf("decoded provenance lost: %+v", ref)
		}
	}
	if roles["https://official.example/product"].Role != "Web reference from configuration" || roles["ws://198.51.100.42:8889"].Role != "Configuration endpoint candidate" || roles["https://unknown.example/"].Role != "" || roles["https://help.example/help"].Source != "Decoded JSON field $.settings.support_url" {
		t.Fatalf("invented or flattened URL role: %+v", roles)
	}
}

func TestEmbeddedMetadataAssetsReachNormalScanningWithScopedPaths(t *testing.T) {
	const metadata = `{"xor_key":"00112233445566778899aabbccddeeff","salt":"0123456789abcdef","mapping":{"server_config.json":"0.bt","monitor_config.json":"1.bt"}}`
	key, _ := hex.DecodeString("00112233445566778899aabbccddeeff0123456789abcdef")
	salt, _ := hex.DecodeString("0123456789abcdef")
	encode := func(plain []byte) []byte {
		data := append([]byte("ZM26"), salt...)
		data = append(data, make([]byte, 8)...)
		for i, value := range plain {
			data = append(data, value^key[i%len(key)])
		}
		return data
	}
	assets := map[string][]byte{
		"assets/zm26_meta.json": []byte(metadata),
		"assets/0.bt": encode([]byte(`{"serverUrl":"https://nested.example/api"}`)),
		"assets/1.bt": encode([]byte("opaque inner encryption")),
	}
	prefix := "outer.apk!/assets/payload.apk!/"
	p := newDeobfTestPipeline(t)
	p.result = types.NewAnalysisResult(t.TempDir())
	p.recoverEmbeddedMetadataAssets(context.Background(), prefix, assets)
	file := p.result.Files[prefix+"assets/0.bt!/server_config.json"]
	if file == nil || len(file.RecoveredStrings) == 0 {
		t.Fatalf("embedded configuration did not enter ordinary scanning with scoped path: %+v", file)
	}
	if p.result.CodeRecovery == nil || p.result.CodeRecovery.ConfigPayloads != 1 {
		t.Fatalf("embedded config recovery was not counted: %+v", p.result.CodeRecovery)
	}
	foundOpaque := false
	for _, issue := range p.result.CodeRecovery.Issues {
		foundOpaque = foundOpaque || issue.Source == prefix+"assets/1.bt"
	}
	if !foundOpaque {
		t.Fatalf("unresolved mapped envelope lost scoped provenance: %+v", p.result.CodeRecovery.Issues)
	}
}

func TestWebSocketSchemeOverridesWebConfigurationFieldName(t *testing.T) {
	for _, field := range []string{"webUrl", "helpUrl", "unknown"} {
		refs := metadataConfigNetworkReferences([]byte(`{"` + field + `":"wss://transport.example/socket"}`))
		if len(refs) != 1 || refs[0].Role != "Configuration endpoint candidate" {
			t.Fatalf("WebSocket hidden by %s field: %+v", field, refs)
		}
	}
}

func TestMetadataDecodedWebSocketEndpointEntersNetworkInventory(t *testing.T) {
	const endpoint = "ws://198.51.100.28:8889/socket"
	values, encrypted := metadataConfigStrings([]byte(`{"serverUrl":"` + endpoint + `"}`))
	if encrypted != 0 || len(values) != 1 {
		t.Fatalf("decoded websocket absent from string evidence: %v", values)
	}
	p := newDeobfTestPipeline(t)
	file := types.NewFileAnalysis("assets/0.bt!/server_config.json", types.FileTypeJSON, 1)
	file.RecoveredStrings = values
	p.dispatchRecoveredArtifacts(context.Background(), file, FileJob{RelPath: file.Path})
	foundURL, foundIP := false, false
	for _, artifact := range file.RecoveredArtifacts {
		foundURL = foundURL || artifact.Kind == "url" && artifact.Preview == endpoint
		foundIP = foundIP || artifact.Kind == "ip_address" && artifact.Preview == "198.51.100.28"
		if artifact.Kind == "domain" && artifact.Preview == "198.51.100.28" {
			t.Fatal("IP host mislabeled as domain")
		}
	}
	if !foundURL || !foundIP {
		t.Fatalf("decoded websocket endpoint lost in normal network inventory: %+v", file.RecoveredArtifacts)
	}
}
