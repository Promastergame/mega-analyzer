package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFirebaseProbeHandlerRejectsBadShapesWithoutNetwork(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/firebase-probe", strings.NewReader(
		`{"dbUrl":"https://evil.example.com","apiKey":"not-a-key","projectNumber":"123"}`))
	req.RemoteAddr = "127.0.0.1:1234"
	rec := httptest.NewRecorder()
	s.handleFirebaseProbe(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"rtdb":null`) || !strings.Contains(body, `"remoteConfig":null`) {
		t.Fatalf("invalid shapes must normalize to null results: %s", body)
	}
}

func TestValidateWorkspaceScanFlagsAcceptsOnlineFirebase(t *testing.T) {
	out, err := validateWorkspaceScanFlags([]string{"-online-firebase", "-online-proxy", "socks5://127.0.0.1:9050"})
	if err != nil {
		t.Fatalf("online flags rejected: %v", err)
	}
	if len(out) != 3 || out[0] != "-online-firebase" || out[2] != "socks5://127.0.0.1:9050" {
		t.Fatalf("unexpected normalized flags: %v", out)
	}
	if _, err := validateWorkspaceScanFlags([]string{"-online-proxy", "ftp://127.0.0.1:21"}); err == nil {
		t.Fatal("non-proxy scheme must be rejected")
	}
	if _, err := validateWorkspaceScanFlags([]string{"-online-proxy", "socks5://"}); err == nil {
		t.Fatal("hostless proxy URL must be rejected")
	}
}

func TestFirebaseProbeHandlerMethod(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/firebase-probe", nil)
	rec := httptest.NewRecorder()
	s.handleFirebaseProbe(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status %d", rec.Code)
	}
}
