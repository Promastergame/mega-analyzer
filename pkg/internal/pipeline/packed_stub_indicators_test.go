package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestMachineGeneratedIdentifierFinding(t *testing.T) {
	res := &types.AnalysisResult{
		AppPackage: "com.pwtia.dxjtz",
		Files: map[string]*types.FileAnalysis{
			"smali/com/lolqxhjj/hvgjtjri/pnlvehl/xoh/Px2cBIQvdBgZJAHLwf3iANaXjC.smali": {
				SmaliClass: &types.SmaliClass{Name: "Lcom/lolqxhjj/hvgjtjri/pnlvehl/xoh/Px2cBIQvdBgZJAHLwf3iANaXjC;"},
				IsAppCode:  true,
			},
		},
	}
	item := machineGeneratedIdentifierFinding(res)
	if item == nil {
		t.Fatal("expected machine-generated identifier finding for a random stub class")
	}
	if !strings.Contains(item.Description, "Px2cBIQvdBgZJAHLwf3iANaXjC") {
		t.Fatalf("description must name the stub class: %s", item.Description)
	}
	// ProGuard-style short names and pure-lowercase tokens must stay out.
	res.Files["smali/com/example/app/a.smali"] = &types.FileAnalysis{
		SmaliClass: &types.SmaliClass{Name: "Lcom/example/app/a;"}, IsAppCode: true,
	}
	item = machineGeneratedIdentifierFinding(res)
	if item == nil {
		t.Fatal("stub hit must survive a benign class in the mix")
	}
	if !strings.Contains(item.Description, "1 app class") {
		t.Fatalf("short ProGuard name must not count: %s", item.Description)
	}
}

func TestMachineGeneratedIdentifierFindingSkipsKnownLibraries(t *testing.T) {
	res := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{
		"smali/org/bouncycastle/pqc/legacy/crypto/rainbow/GF2nPolynomialElement.smali": {
			SmaliClass: &types.SmaliClass{Name: "Lorg/bouncycastle/pqc/legacy/crypto/rainbow/GF2nPolynomialElement;"}, IsAppCode: true,
		},
	}}
	if got := machineGeneratedIdentifierFinding(res); got != nil {
		t.Fatalf("known library class must not create machine-generated finding: %+v", got)
	}
}

// Regression: a completed GNN run on a scan whose embedded-recovery stage
// never created a CodeRecovery summary used to panic with a nil-pointer
// dereference at the HighEntropyAssets check.
func TestGNNStaticMismatchFindingNilCodeRecovery(t *testing.T) {
	diag := &types.GNNDiagnostics{Status: "complete", MethodsProcessed: 120, AcceptedFindings: 0}

	// Dynamic-load evidence alone still yields the finding.
	res := &types.AnalysisResult{
		GNNDiagnostics: diag,
		Files: map[string]*types.FileAnalysis{
			"smali/com/example/Stub.smali": {
				IsAppCode: true,
				Matches:   []types.Match{{Categorized: types.Categorized{Category: types.CategoryDynamicLoad}}},
			},
		},
	}
	if item := gnnStaticMismatchFinding(res); item == nil {
		t.Fatal("expected mismatch finding from dynamic-load evidence with nil CodeRecovery")
	}

	// Coverage-counter evidence alone also yields it.
	res = &types.AnalysisResult{GNNDiagnostics: diag}
	res.Coverage.SkippedAPKResources = 3
	if item := gnnStaticMismatchFinding(res); item == nil {
		t.Fatal("expected mismatch finding from skipped resources with nil CodeRecovery")
	}

	// No static evidence at all: plain nil, no panic.
	res = &types.AnalysisResult{GNNDiagnostics: diag}
	if item := gnnStaticMismatchFinding(res); item != nil {
		t.Fatalf("expected no finding without static evidence, got %+v", item)
	}
}

func TestGNNStaticMismatchFinding(t *testing.T) {
	res := &types.AnalysisResult{
		GNNDiagnostics: &types.GNNDiagnostics{
			Status: "complete", MethodsProcessed: 9573, AcceptedFindings: 0, UncertainPredictions: 5721,
		},
		CodeRecovery: &types.CodeRecoverySummary{HighEntropyAssets: []types.HighEntropyAsset{{Path: "assets/x"}}},
	}
	item := gnnStaticMismatchFinding(res)
	if item == nil {
		t.Fatal("expected classifier-mismatch finding when static packing evidence exists")
	}
	if !strings.Contains(item.Description, "5721") {
		t.Fatalf("description must report the uncertain count: %s", item.Description)
	}
}
