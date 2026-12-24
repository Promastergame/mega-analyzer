package onlineprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testCorpus = `<string name="firebase_database_url">https://demo-1234.firebaseio.com</string>
<string name="google_api_key">AIzaSyD-mock-firebase-key-1234567</string>
<string name="gcm_defaultSenderId">123456789012</string>
<string name="google_app_id">1:123456789012:android:abcdef0123456789</string>`

func TestExtractInputs(t *testing.T) {
	in := Extract(testCorpus, "com.example.app", "aa:bb:cc")
	if in.DatabaseURL != "https://demo-1234.firebaseio.com" {
		t.Fatalf("database url: %q", in.DatabaseURL)
	}
	if !strings.HasPrefix(in.GoogleAPIKey, "AIza") || in.ProjectNumber != "123456789012" {
		t.Fatalf("key/project: %q %q", in.GoogleAPIKey, in.ProjectNumber)
	}
	if in.GoogleAppID == "" || in.CertSHA1 != "AABBCC" {
		t.Fatalf("app id/cert: %q %q", in.GoogleAppID, in.CertSHA1)
	}
}

func TestExtractProjectNumberFallbackFromAppID(t *testing.T) {
	in := Extract(`<string name="google_app_id">1:210987654321:android:deadbeef</string>`, "com.example.app", "")
	if in.ProjectNumber != "210987654321" {
		t.Fatalf("fallback project number: %q", in.ProjectNumber)
	}
}

func TestValidateRTDBURLRejectsSSRFShapes(t *testing.T) {
	for _, raw := range []string{
		"http://demo.firebaseio.com",
		"https://user@demo.firebaseio.com",
		"https://demo.firebaseio.com:8443",
		"https://demo.firebaseio.com/admin",
		"https://127.0.0.1",
		"https://evil.example.com",
		"https://demo.firebaseio.com.evil.com",
	} {
		if _, ok := ValidateRTDBURL(raw); ok {
			t.Fatalf("accepted unsafe URL %q", raw)
		}
	}
	for _, raw := range []string{
		"https://demo.firebaseio.com",
		"https://demo-1.europe-west1.firebasedatabase.app/",
	} {
		if _, ok := ValidateRTDBURL(raw); !ok {
			t.Fatalf("rejected valid URL %q", raw)
		}
	}
}

func TestRunRTDBPublicReadAndRemoteConfigAnalysis(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":{"u1":{}},"config":{}}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Android-Package") != "com.example.app" {
			t.Errorf("missing package header")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":"ACTIVE","templateVersion":7,"entries":{"update_url":"https://cdn.example.net/payload.apk","gate_link":"https://promo.example.org/landing","plain":"hello"}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	in := Extract(testCorpus, "com.example.app", "AABBCC")
	res := Run(context.Background(), in, Options{HTTPClient: server.Client(), RTDBBaseURL: server.URL, RemoteConfigBase: server.URL})
	if res.RTDB == nil || res.RTDB.Classification != "public_read" || len(res.RTDB.TopLevelKeys) != 2 {
		t.Fatalf("rtdb: %+v", res.RTDB)
	}
	if res.RemoteConfig == nil || res.RemoteConfig.TotalEntries != 3 {
		t.Fatalf("remote config: %+v", res.RemoteConfig)
	}
	rules := map[string]bool{}
	for _, f := range res.Findings {
		rules[f.RuleID] = true
	}
	for _, want := range []string{"firebase.rtdb_public_read", "firebase.remote_config_payload_url", "firebase.remote_config_dynamic_url", "firebase.remote_config_fetched"} {
		if !rules[want] {
			t.Fatalf("missing finding %s in %v", want, rules)
		}
	}
	if len(res.IOCs) != 2 {
		t.Fatalf("expected 2 IOC hosts, got %v", res.IOCs)
	}
	if res.APIKeyPresent != true || !strings.Contains(res.APIKeyMasked, "…") || strings.Contains(res.APIKeyMasked, "mock-firebase") {
		t.Fatalf("api key must be masked: present=%v masked=%q", res.APIKeyPresent, res.APIKeyMasked)
	}
}

func TestRunInvalidProxyURLIsProbeError(t *testing.T) {
	in := Extract(testCorpus, "com.example.app", "")
	res := Run(context.Background(), in, Options{ProxyURL: "://not a url"})
	if res.Status != "probe_error" || len(res.Errors) == 0 {
		t.Fatalf("expected probe_error with recorded error, got %+v", res)
	}
}

func TestRunRTDBAuthRequired(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	in := Extract(testCorpus, "com.example.app", "")
	res := Run(context.Background(), in, Options{HTTPClient: server.Client(), RTDBBaseURL: server.URL, RemoteConfigBase: server.URL})
	if res.RTDB == nil || res.RTDB.Classification != "auth_required" {
		t.Fatalf("rtdb: %+v", res.RTDB)
	}
}

func TestAnalyzeEntriesSecrets(t *testing.T) {
	findings, _ := AnalyzeEntries(map[string]string{
		"api_token": "Bearer abcdef0123456789",
		"note":      "nothing here",
	})
	found := false
	for _, f := range findings {
		if f.RuleID == "firebase.remote_config_secret_leak" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected secret leak finding, got %+v", findings)
	}
}
