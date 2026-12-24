package apkloader

import (
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/testutil"
)

func TestDebugSigningDiagnosticReportsVerifiedSignatures(t *testing.T) {
	previous := Standalone()
	SetStandalone(true)
	t.Cleanup(func() { SetStandalone(previous) })
	dir := testutil.TempDir(t)
	output := filepath.Join(dir, "app.apk")
	writeTinyAPK(t, output)
	r := NewAPKRebuilderWithOptions(BuildOptions{SourceDir: dir})
	if err := r.signAndVerify(output); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, diagnostic := range r.GetDiagnostics() {
		if diagnostic.Code == "APK_SIGNED_DEBUG_UNVERIFIED" {
			t.Fatal("a successfully verified signature was reported as unverified")
		}
		if diagnostic.Code == "APK_SIGNED_DEBUG_VERIFIED" {
			found = true
			if diagnostic.Severity != DiagWarn || !strings.Contains(diagnostic.Message, "new test key") || !strings.Contains(diagnostic.Message, "v1/v2/v3 signatures verified") {
				t.Fatalf("test-key limitation or verification verdict lost: %+v", diagnostic)
			}
		}
	}
	if !found {
		t.Fatal("missing verified test-key diagnostic")
	}
}
