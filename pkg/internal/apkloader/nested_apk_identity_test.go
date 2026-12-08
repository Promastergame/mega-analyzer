package apkloader

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func identityTestAPK(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for name, content := range entries {
		f, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestPrepareInputPreservesOuterAPKAndNestedPayload(t *testing.T) {
	inner := identityTestAPK(t, map[string][]byte{"AndroidManifest.xml": []byte(`<manifest package="dApp.binance.Trading.Signals"><application/></manifest>`), "classes.dex": []byte("nested code")})
	outer := identityTestAPK(t, map[string][]byte{
		"AndroidManifest.xml": []byte(`<manifest package="com.google.installer"><application/></manifest>`),
		"classes.dex":         []byte("outer code"), "assets/base.apk": inner,
		"assets/shield/apk.shield-v1.pro.so": []byte("opaque outer shield"),
	})
	root := t.TempDir()
	input := filepath.Join(root, "outer.apk")
	if err := os.WriteFile(input, outer, 0600); err != nil {
		t.Fatal(err)
	}
	e := NewExtractor()
	e.TempDir = root
	prepared, err := e.PrepareInput(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(prepared, "AndroidManifest.xml"))
	if err != nil || !strings.Contains(string(manifest), `package="com.google.installer"`) {
		t.Fatalf("outer manifest replaced: %s, %v", manifest, err)
	}
	for name, want := range map[string][]byte{"classes.dex": []byte("outer code"), "assets/base.apk": inner, "assets/shield/apk.shield-v1.pro.so": []byte("opaque outer shield")} {
		got, err := os.ReadFile(filepath.Join(prepared, filepath.FromSlash(name)))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("outer member %s lost or replaced: %v", name, err)
		}
	}
	if strings.HasPrefix(filepath.Base(prepared), "apk_merged_") {
		t.Fatalf("outer APK treated as split bundle: %s", prepared)
	}
}

func TestInspectAPKSigningKeepsOuterUnsignedAndNestedSignerSeparate(t *testing.T) {
	root := t.TempDir()
	innerPath := filepath.Join(root, "inner.apk")
	inner := identityTestAPK(t, map[string][]byte{"AndroidManifest.xml": []byte(`<manifest package="payload.app"/>`), "classes.dex": []byte("code")})
	if err := os.WriteFile(innerPath, inner, 0600); err != nil {
		t.Fatal(err)
	}
	key, cert, err := generateDebugCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if err := SignV2V3(innerPath, key, cert, 28); err != nil {
		t.Fatal(err)
	}
	inner, err = os.ReadFile(innerPath)
	if err != nil {
		t.Fatal(err)
	}
	nestedSigning := InspectAPKSigningBytes(inner)
	if nestedSigning == nil || nestedSigning.Unsigned || nestedSigning.SigningBlockUnverified || len(nestedSigning.Certificates) != 1 || !nestedSigning.Certificates[0].Verified {
		t.Fatalf("nested signature lost: %+v", nestedSigning)
	}
	outer := identityTestAPK(t, map[string][]byte{"AndroidManifest.xml": []byte(`<manifest package="outer.installer"/>`), "assets/base.apk": inner})
	outerPath := filepath.Join(root, "outer.apk")
	if err := os.WriteFile(outerPath, outer, 0600); err != nil {
		t.Fatal(err)
	}
	for _, got := range []*types.APKSigningInfo{InspectAPKSigning(outerPath), InspectAPKSigningBytes(outer)} {
		if got == nil || !got.Unsigned || got.SigningBlockUnverified || len(got.Certificates) != 0 {
			t.Fatalf("nested signature borrowed by outer: %+v", got)
		}
	}
}

func TestInspectAPKSigningDoesNotCallUnreadableMaterialUnsigned(t *testing.T) {
	data := identityTestAPK(t, map[string][]byte{"AndroidManifest.xml": []byte(`<manifest package="app"/>`), "META-INF/CERT.RSA": []byte("unreadable signature")})
	if got := InspectAPKSigningBytes(data); got == nil || got.Unsigned {
		t.Fatalf("unverified material mislabeled unsigned: %+v", got)
	}
}
