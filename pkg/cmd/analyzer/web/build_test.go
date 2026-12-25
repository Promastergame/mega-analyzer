package web

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"mega-analyzer/pkg/internal/testutil"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestBuildAndDecodeUseNativeManagedPaths(t *testing.T) {
	if !validModes["build"] || !toolSlugs["/build"] || filelessModes["build"] {
		t.Fatal("APK build is not a file-backed web tool")
	}
	target, out := filepath.Join(testutil.TempDir(t), "project.zip"), testutil.TempDir(t)
	args := buildModeArgs("build", []string{target}, out, "", "", "", []string{"-compression-mode", "best"})
	want := []string{"-build", "-t", target, "-o", filepath.Join(out, "app.apk"), "-no-tui", "-no-color", "-compression-mode", "best", "-standalone", "-use-aapt2=false"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("build arguments = %q; want %q", args, want)
	}
	namedArgs := buildModeArgs("build", []string{target}, out, "", "", "", []string{"-apk-name", "minecraft.apk"})
	namedWant := []string{"-build", "-t", target, "-o", filepath.Join(out, "minecraft.apk"), "-no-tui", "-no-color", "-standalone", "-use-aapt2=false"}
	if !reflect.DeepEqual(namedArgs, namedWant) {
		t.Fatalf("named build arguments = %q; want %q", namedArgs, namedWant)
	}
	decode := buildModeArgs("decode", []string{"app.apk"}, out, "", "", "", []string{"-java-view", "-copy-original"})
	if !slices.Contains(decode, "-standalone") || !slices.Contains(decode, "-java-view") || decode[4] != out {
		t.Fatalf("decode lost native mode, output path, or pseudocode option: %q", decode)
	}
}

func TestTransformFlagsRejectExternalToolsAndPathOverrides(t *testing.T) {
	for _, mode := range []string{"decode", "build"} {
		for _, args := range [][]string{
			{"-o", "elsewhere.apk"}, {"-t", "other.zip"}, {"-clean-output"},
			{"-standalone=false"}, {"-use-aapt2"}, {"-aapt2", "aapt2.exe"},
			{"-ks", "private.jks"}, {"-decode-backend", "apktool"}, {"-full"},
			{"-standalone", "-standalone"}, {"-compression-mode", "../../file"},
		} {
			if _, err := validateWebModeFlags(mode, args); err == nil {
				t.Errorf("%s accepted unsafe/unsupported options %q", mode, args)
			}
		}
	}
	for mode, args := range map[string][]string{
		"decode": {"-java-view", "-copy-original", "-no-resources", "-no-smali"},
		"build":  {"-compression-mode", "best", "-no-sign", "-no-align"},
	} {
		got, err := validateWebModeFlags(mode, args)
		if err != nil || !reflect.DeepEqual(got, args) {
			t.Errorf("%s rejected supported options: %q %v", mode, got, err)
		}
	}
	if _, err := validateWebModeFlags("decode", []string{"-no-sign"}); err == nil {
		t.Fatal("decode accepted build-only option")
	}
	if _, err := validateWebModeFlags("build", []string{"-java-view"}); err == nil {
		t.Fatal("build accepted decode-only option")
	}
}

func TestAPKResultNames(t *testing.T) {
	for _, name := range []string{"minecraft.apk", "my-project_2.xapk", "Тетрис.apk", "_CON.apk", "QA release 0.apk", "my.app.v2.xapk", strings.Repeat("a", 176) + ".apk"} {
		if _, err := validateWebModeFlags("build", []string{"-apk-name", name}); err != nil {
			t.Errorf("rejected valid result name %q: %v", name, err)
		}
	}
	for _, name := range []string{".apk", "../escape.apk", "a/b.apk", "a\n.apk", "a\x00.apk", "CON.apk", "CON.foo.apk", "LPT1.xapk", "name.exe", " bad.apk", "bad .apk", "bad..apk", "bad?.apk", strings.Repeat("a", 177) + ".apk"} {
		if _, err := validateWebModeFlags("build", []string{"-apk-name", name}); err == nil {
			t.Errorf("accepted invalid result name %q", name)
		}
	}
}

func TestReleaseFlagsAcceptOnlyManagedKeyPathAndCompression(t *testing.T) {
	valid := []string{"-sign-pkcs12", "/credentials/signing.p12", "-compression-level", "9", "-allow-signer-change", "-apk-name", "QA release.apk"}
	if got, err := validateWebModeFlags("build", valid); err != nil || !reflect.DeepEqual(got, valid) {
		t.Fatalf("valid release options rejected: %q %v", got, err)
	}
	for _, args := range [][]string{
		{"-sign-pkcs12", "C:/private/key.p12"}, {"-sign-pkcs12", "/credentials/../key.p12"},
		{"-sign-pkcs12"}, {"-compression-level", "10"}, {"-compression-level", "-1"},
		{"-compression-level", "4.5"}, {"-compression-level", "secret"}, {"-compression-level"},
		{"-compression-level", "9", "-compression-level", "0"},
	} {
		if _, err := validateWebModeFlags("build", args); err == nil {
			t.Errorf("unsafe release flags accepted: %q", args)
		}
	}
	if _, err := validateWebModeFlags("decode", valid); err == nil {
		t.Fatal("decode accepted build release flags")
	}
}

func projectUpload(t *testing.T, filename, flags string) *http.Request {
	t.Helper()
	var archive bytes.Buffer
	z := zip.NewWriter(&archive)
	f, err := z.Create("AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(`<manifest package="example.test"/>`)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return projectUploadBytes(t, filename, flags, archive.Bytes())
}

func projectUploadBytes(t *testing.T, filename, flags string, payload []byte) *http.Request {
	t.Helper()
	archive := bytes.NewBuffer(payload)
	var body bytes.Buffer
	m := multipart.NewWriter(&body)
	for key, value := range map[string]string{"mode": "build", "flags": flags} {
		if err := m.WriteField(key, value); err != nil {
			t.Fatal(err)
		}
	}
	f, err := m.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(archive.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/scan", &body)
	r.Header.Set("Content-Type", m.FormDataContentType())
	return r
}

func TestBuildUploadValidationReleasesBudget(t *testing.T) {
	s, _ := workspaceServer(t)
	before := uploadInflightBytes.Load()
	// Rejection keys on content, not the file name: plain text named
	// .zip fails the ZIP magic gate, while ZIP bytes under any name pass
	// it (covered by TestHasZipMagicIgnoresExtension) and reach flag
	// validation below.
	for _, input := range []struct {
		name, flags string
		payload     []byte
	}{
		{"project.zip", "[]", []byte("not a zip")},
		{"project.zip", `["-o","escape.apk"]`, nil},
		{"project.zip", `["-standalone=false"]`, nil},
	} {
		rr := httptest.NewRecorder()
		req := projectUpload(t, input.name, input.flags)
		if input.payload != nil {
			req = projectUploadBytes(t, input.name, input.flags, input.payload)
		}
		s.handleScan(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("%+v accepted: %d %s", input, rr.Code, rr.Body.String())
		}
		if len(s.scanQueue().tickets) != 0 || uploadInflightBytes.Load() != before {
			t.Fatal("rejected build leaked a queue ticket or upload budget")
		}
	}
}

func TestBuildUploadQueuesProjectInWorkspace(t *testing.T) {
	s, ws := workspaceServer(t)
	q := s.scanQueue()
	// Hold the worker slots so this tests admission, ownership and cancellation
	// without launching another analyzer process from the test binary.
	q.mu.Lock()
	q.limit = 0
	q.mu.Unlock()
	defer q.shutdown()
	before := uploadInflightBytes.Load()
	rr := httptest.NewRecorder()
	s.handleScan(rr, projectUpload(t, "project.ZIP", `["-compression-mode","balanced"]`))
	var response map[string]string
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &response) != nil {
		t.Fatalf("project not admitted: %d %s", rr.Code, rr.Body.String())
	}
	jobsMu.Lock()
	job := jobs[response["id"]]
	jobsMu.Unlock()
	if job == nil {
		t.Fatal("build job not registered")
	}
	t.Cleanup(func() { jobsMu.Lock(); delete(jobs, job.id); jobsMu.Unlock() })
	if response["mode"] != "build" || response["status"] != "queued" || job.mode != "build" {
		t.Fatalf("wrong build job: %v", response)
	}
	rel, err := filepath.Rel(ws.path, response["output"])
	if err != nil || !filepath.IsLocal(rel) || !strings.HasSuffix(response["workspace_path"], job.id) {
		t.Fatalf("unmanaged build output: %v", response)
	}
	if _, err := os.Stat(filepath.Join(job.tmpDir, "file", "project.ZIP")); err != nil {
		t.Fatalf("project upload not retained for queued builder: %v", err)
	}
	job.stop()
	if !job.isDone() || job.status() != "stopped" || uploadInflightBytes.Load() != before {
		t.Fatal("cancelled build did not release its upload")
	}
}

func TestBuildPageAvailableOnReload(t *testing.T) {
	rr := httptest.NewRecorder()
	(&Server{}).serveApp(rr, httptest.NewRequest(http.MethodGet, "/build", nil))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `id="buildSettings"`) {
		t.Fatalf("build page unavailable: %d", rr.Code)
	}
}

func TestDecodedSmaliCanBePreviewedAsText(t *testing.T) {
	s, ws := workspaceServer(t)
	content := ".class public Lexample/Main;\n.super Ljava/lang/Object;\n"
	if err := os.WriteFile(filepath.Join(ws.path, "Main.smali"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	s.handleWorkspaceFile(rr, httptest.NewRequest(http.MethodGet, "/api/workspace/file?path=Main.smali&preview=1", nil))
	if rr.Code != http.StatusOK || rr.Body.String() != content || rr.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("Smali preview failed: %d %s", rr.Code, rr.Body.String())
	}
}
