package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func librarySmaliFile(quad string, socket bool) *types.FileAnalysis {
	class := &types.SmaliClass{Name: "Lcom/amazon/device/iap/internal/util/a;"}
	method := types.SmaliMethod{Name: "c"}
	method.StringConsts = []types.StringConstant{{Value: quad, Register: "v5"}}
	method.StringConsts[0].Line = 307
	if socket {
		method.Invokes = []types.Invoke{{Class: "Ljava/net/Socket;", Method: "<init>"}}
	}
	class.Methods = []types.SmaliMethod{method}
	return &types.FileAnalysis{
		Path:       "smali/com/amazon/device/iap/internal/util/a.smali",
		SmaliClass: class,
		IsLibrary:  true,
	}
}

func TestLiteralNetworkReferencesSkipsLibraryVersionQuad(t *testing.T) {
	refs := literalNetworkReferences(librarySmaliFile("2.0.76.4", false))
	for _, ref := range refs {
		if strings.Contains(ref.value, "2.0.76.4") {
			t.Fatalf("library version quad kept as network reference: %+v", refs)
		}
	}

	refs = literalNetworkReferences(librarySmaliFile("203.0.113.99", true))
	found := false
	for _, ref := range refs {
		if strings.Contains(ref.value, "203.0.113.99") {
			found = true
		}
	}
	if !found {
		t.Fatalf("socket-using library quad must be retained: %+v", refs)
	}
}
