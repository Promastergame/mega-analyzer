package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type siteCheckTransport func(*http.Request) (*http.Response, error)

func (f siteCheckTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newSiteCheckServer(t *testing.T, backend string) *Server {
	t.Helper()
	t.Setenv("SITE_CHECK_BACKEND_URL", "")
	s, err := New(Options{Host: "127.0.0.1", SiteCheckBackendURL: backend})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func siteCheckRequest(path, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestSiteCheckEmbeddedRoutesWithoutBackend(t *testing.T) {
	s := newSiteCheckServer(t, "")
	router := s.routes()
	for _, path := range []string{"/site-check", "/static/site-check.js", "/static/site-check.css"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest("GET", "http://127.0.0.1"+path, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d", path, w.Code)
		}
		if path == "/site-check" && !strings.Contains(w.Body.String(), `src="/static/site-check.js"`) {
			t.Fatal("inspector script missing")
		}
	}
	for _, action := range []string{"site-inspect", "site-browser"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, siteCheckRequest("/.netlify/functions/"+action, `{"url":"https://target.example.com"}`))
		if w.Code != 503 || !strings.Contains(w.Body.String(), "remote_backend_required") {
			t.Fatalf("%s: %d %s", action, w.Code, w.Body.String())
		}
	}
}

func TestSiteCheckRelaySendsOnlyURLToConfiguredService(t *testing.T) {
	s := newSiteCheckServer(t, "https://backend.example.com/service/")
	calls := 0
	s.siteCheckClient.Transport = siteCheckTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != "https://backend.example.com/service/.netlify/functions/site-browser" {
			t.Fatal(r.URL)
		}
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Origin") != "" || r.Header.Get("X-MA-Token") != "" {
			t.Fatal("forwarded private headers")
		}
		data, _ := io.ReadAll(r.Body)
		var input map[string]string
		if json.Unmarshal(data, &input) != nil || len(input) != 1 || input["url"] != "https://target.example.com/path" {
			t.Fatalf("body: %s", data)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}, "Set-Cookie": {"secret=1"}}, Body: io.NopCloser(strings.NewReader(`{"provider":"fixture"}`))}, nil
	})
	r := siteCheckRequest("/.netlify/functions/site-browser?private=1", `{"url":"https://target.example.com/path#fragment","cookie":"secret"}`)
	r.Header.Set("Cookie", "private=1")
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("X-MA-Token", "secret")
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, r)
	if calls != 1 || w.Code != 200 || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d calls, response: %d %s", calls, w.Code, w.Body.String())
	}
}

func TestSiteCheckGuardsAndRequestLimits(t *testing.T) {
	s := newSiteCheckServer(t, "https://backend.example.com")
	s.token = "pairing-token"
	s.siteCheckClient.Transport = siteCheckTransport(func(*http.Request) (*http.Response, error) { t.Fatal("must not contact service"); return nil, nil })
	for _, tc := range []struct {
		name, body, header, value string
		status                    int
	}{
		{"no token", `{}`, "", "", 401},
		{"cross origin", `{}`, "Origin", "https://evil.example.com", 403},
		{"cross site", `{}`, "Sec-Fetch-Site", "cross-site", 403},
		{"bad JSON", `{broken`, "X-MA-Token", s.token, 400},
		{"private target", `{"url":"http://127.0.0.1/private"}`, "X-MA-Token", s.token, 400},
		{"huge request", strings.Repeat("a", 4097), "X-MA-Token", s.token, 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := siteCheckRequest("/.netlify/functions/site-inspect", tc.body)
			r.Header.Set(tc.header, tc.value)
			s.routes().ServeHTTP(w, r)
			if w.Code != tc.status || !strings.Contains(w.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestSiteCheckRemoteFailuresAndLimits(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		status                      int
		contentType, body, location string
		want                        int
	}{
		{"not JSON", 200, "text/html", "<html>", "", 502},
		{"invalid JSON", 200, "application/json", "{broken", "", 502},
		{"large reply", 200, "application/json", `{"data":"` + strings.Repeat("a", 6*1024*1024) + `"}`, "", 502},
		{"redirect", 302, "application/json", `{}`, "https://target.example.com/", 502},
		{"service limit", 429, "application/json", `{"error":"rateLimit"}`, "", 429},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSiteCheckServer(t, "https://backend.example.com")
			calls := 0
			s.siteCheckClient.Transport = siteCheckTransport(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Content-Type": {tc.contentType}, "Location": {tc.location}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			w := httptest.NewRecorder()
			s.routes().ServeHTTP(w, siteCheckRequest("/.netlify/functions/site-inspect", `{"url":"example.com"}`))
			if w.Code != tc.want || calls != 1 {
				t.Fatalf("response %d, service calls %d", w.Code, calls)
			}
		})
	}
	s := newSiteCheckServer(t, "https://backend.example.com")
	for i := 0; i < 3; i++ {
		s.siteCheckSlots <- struct{}{}
	}
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, siteCheckRequest("/.netlify/functions/site-inspect", `{"url":"example.com"}`))
	if w.Code != 429 {
		t.Fatalf("concurrency limit: %d", w.Code)
	}
}

func TestSiteCheckCancellationReachesService(t *testing.T) {
	s := newSiteCheckServer(t, "https://backend.example.com")
	ctx, cancel := context.WithCancel(context.Background())
	s.siteCheckClient.Transport = siteCheckTransport(func(r *http.Request) (*http.Response, error) {
		cancel()
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, siteCheckRequest("/.netlify/functions/site-browser", `{"url":"example.com"}`).WithContext(ctx))
	if w.Code != 502 || len(s.siteCheckSlots) != 0 {
		t.Fatal("cancel did not release relay slot")
	}
}

func TestSiteCheckBackendConfiguration(t *testing.T) {
	for _, value := range []string{"http://backend.example.com", "https://user:secret@backend.example.com", "https://backend.example.com?x=1", "https://backend.example.com?", "https://backend.example.com#", "https://backend.example.com#x", "https://127.0.0.1", "https://backend.example.com:8443"} {
		t.Setenv("SITE_CHECK_BACKEND_URL", value)
		if _, err := New(Options{}); err == nil {
			t.Fatalf("accepted %s", value)
		}
	}
	t.Setenv("SITE_CHECK_BACKEND_URL", "https://backend.example.com")
	s, err := New(Options{})
	if err != nil || s.opts.SiteCheckBackendURL != "https://backend.example.com" {
		t.Fatalf("environment configuration: %v", err)
	}
}

func TestSiteCheckURLWithoutSchemeCanContainColonInPathOrQuery(t *testing.T) {
	u, err := normalizeSiteCheckURL("example.com/path:section?time=12:30")
	if err != nil || u.String() != "https://example.com/path:section?time=12:30" {
		t.Fatalf("bare URL normalization: %v, %v", u, err)
	}
}
