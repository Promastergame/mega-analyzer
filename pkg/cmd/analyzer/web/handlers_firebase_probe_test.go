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

func TestFirebaseProbeHandlerMethod(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/firebase-probe", nil)
	rec := httptest.NewRecorder()
	s.handleFirebaseProbe(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status %d", rec.Code)
	}
}
