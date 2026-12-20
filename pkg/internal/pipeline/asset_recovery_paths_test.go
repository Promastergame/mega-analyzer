package pipeline

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"mega-analyzer/pkg/internal/testutil"
	"mega-analyzer/pkg/internal/types"
)

func TestReadAssetFileAllowsNestedAssetsAndRejectsEscapes(t *testing.T) {
	root := testutil.TempDir(t)
	dir := filepath.Join(root, "assets", "tohdE")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "wtAuFco19.bin")
	if err := os.WriteFile(path, []byte("encrypted container"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tohdE/wtAuFco19.bin", "assets/tohdE/wtAuFco19.bin"} {
		data, gotPath := readAssetFile(root, name)
		if string(data) != "encrypted container" || gotPath != path {
			t.Fatalf("nested asset unavailable: %q: %q, %q", name, data, gotPath)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "outside.bin"), []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../outside.bin", "tohdE/../../outside.bin", "/outside.bin", "C:/outside.bin", "tohdE/./wtAuFco19.bin"} {
		if data, path := readAssetFile(root, name); data != nil || path != "" {
			t.Fatalf("unsafe path accepted: %q", name)
		}
	}
	// Exact names take priority over collision-renamed copies.
	if err := os.WriteFile(filepath.Join(dir, "wtAuFco19_dup1.bin"), []byte("duplicate"), 0600); err != nil {
		t.Fatal(err)
	}
	data, _ := readAssetFile(root, "tohdE/wtAuFco19.bin")
	if string(data) != "encrypted container" {
		t.Fatalf("duplicate shadowed exact asset: %q", data)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	data, _ = readAssetFile(root, "tohdE/wtAuFco19.bin")
	if string(data) != "duplicate" {
		t.Fatalf("collision-renamed nested asset lost: %q", data)
	}
}

func TestReadAssetFileKeepsByteLimit(t *testing.T) {
	root := testutil.TempDir(t)
	if err := os.Mkdir(filepath.Join(root, "assets"), 0755); err != nil {
		t.Fatal(err)
	}
	file, err := os.Create(filepath.Join(root, "assets", "large.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(decryptorMaxAssetBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	if data, _ := readAssetFile(root, "large.bin"); data != nil {
		t.Fatal("oversized asset accepted")
	}
}

func TestKnownAssetsDoNotConsumeEncryptedCandidateBudget(t *testing.T) {
	root := testutil.TempDir(t)
	assets := filepath.Join(root, "assets")
	if err := os.Mkdir(assets, 0755); err != nil {
		t.Fatal(err)
	}
	media := append([]byte("\x89PNG"), bytes.Repeat([]byte{0x4c}, payloadRecoveryMinSize)...)
	for i := 0; i <= payloadRecoveryMaxFiles; i++ {
		if err := os.WriteFile(filepath.Join(assets, fmt.Sprintf("a%03d.png", i)), media, 0600); err != nil {
			t.Fatal(err)
		}
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	stage2 := buildEncryptedContainer(t, key, []byte{0xae, 0xe6, 0x65, 0x8c}, dexImage())
	if err := os.WriteFile(filepath.Join(assets, "z-stage2.bin"), stage2, 0600); err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{result: types.NewAnalysisResult(root), fogKeys: newFogKeyRegistry()}
	p.registerFogKeyCandidate(key)
	recovered := p.recoverEncryptedPayloads()
	if len(recovered) != 1 || len(p.result.ArtifactFindings) != 1 || p.result.ArtifactFindings[0].Path != "assets/z-stage2.bin" {
		t.Fatalf("media exhausted transform budget before stage2: %d / %+v", len(recovered), p.result.ArtifactFindings)
	}
}

func TestEmbeddedAssetInventoryPrioritizesCodeAndOpaqueContainers(t *testing.T) {
	root := testutil.TempDir(t)
	assets := filepath.Join(root, "assets")
	if err := os.MkdirAll(filepath.Join(assets, "zz-nested"), 0755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= embeddedAssetMaxFiles; i++ {
		if err := os.WriteFile(filepath.Join(assets, fmt.Sprintf("a%03d.png", i)), []byte("\x89PNG normal SDK image"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	code := embeddedTestDEX()
	for name, data := range map[string][]byte{"zz-nested/stage2.bin": bytes.Repeat([]byte{0xff}, 1024), "zz-disguised.png": code} {
		if err := os.WriteFile(filepath.Join(assets, filepath.FromSlash(name)), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	loaded, _, issues := readEmbeddedAssets(root)
	if len(loaded) != embeddedAssetMaxFiles || loaded["assets/zz-nested/stage2.bin"] == nil || !bytes.Equal(loaded["assets/zz-disguised.png"], code) || len(issues) != 1 {
		t.Fatalf("important assets starved by SDK media: loaded=%d, issues=%+v", len(loaded), issues)
	}
}
