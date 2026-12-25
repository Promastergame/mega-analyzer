// Package onlineprobe implements the opt-in live Firebase probe
// (--online-firebase). It is off by default and never runs in the WASM
// build: every request goes to a hardcoded Google host or an SSRF-validated
// Firebase database host, with a 5s total timeout, no redirects and a
// 64 KiB bounded body read. Network failures degrade to status
// "probe_error" and never alter static findings.
package onlineprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"mega-analyzer/pkg/internal/types"
)

const (
	defaultRemoteConfigBase = "https://firebaseremoteconfig.googleapis.com"
	maxBodyBytes            = 65536
)

// Inputs are the raw probe parameters extracted from the artifact. The API
// key stays out of types.OnlineProbeResult (masked there only).
type Inputs struct {
	DatabaseURL   string
	GoogleAPIKey  string
	ProjectNumber string
	GoogleAppID   string
	PackageName   string
	CertSHA1      string // uppercase, no colons
}

// Options allows tests to point the probe at a local server; production
// leaves both bases empty (hardcoded Google host / validated RTDB host).
type Options struct {
	HTTPClient       *http.Client
	RTDBBaseURL      string
	RemoteConfigBase string
	// ProxyURL routes probe requests through this proxy (http:// or
	// socks5://, e.g. a local Tor instance). Empty means direct.
	ProxyURL string
}

var (
	rtdbHostRe      = regexp.MustCompile(`^[a-z0-9-]+\.firebaseio\.com$`)
	rtdbAltHostRe   = regexp.MustCompile(`^[a-z0-9-]+\.[a-z0-9-]+\.firebasedatabase\.app$`)
	projectNumberRe = regexp.MustCompile(`^\d{6,16}$`)
	googleAPIKeyRe  = regexp.MustCompile(`AIza[0-9A-Za-z_-]{20,}`)
	firebaseURLRe   = regexp.MustCompile(`https://[a-z0-9-]+\.firebaseio\.com|https://[a-z0-9-]+\.[a-z0-9-]+\.firebasedatabase\.app`)
	payloadURLRe    = regexp.MustCompile(`(?i)https?://[^\s"'<>]+\.(apk|dex|jar|zip|so)(\?[^\s"'<>]*)?(#[^\s"'<>]*)?$`)
	ipv4Re          = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	urlRe           = regexp.MustCompile(`https?://[^\s"'<>]+`)
	dynamicKeyRe    = regexp.MustCompile(`(?i)(webview|redirect|gate|cloak|c2|update_url|target_url|offer|link)`)
	secretPatterns  = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"stripe live key", regexp.MustCompile(`sk_live_[0-9A-Za-z]{8,}`)},
		{"GitHub token", regexp.MustCompile(`ghp_[0-9A-Za-z]{20,}`)},
		{"AWS access key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
		{"private key block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
		{"bearer token", regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._-]{10,}`)},
	}
)

// Extract pulls Firebase parameters out of a text corpus (strings.xml,
// google-services.json, manifest source, matched evidence text).
func Extract(corpus, packageName, certSHA1 string) Inputs {
	in := Inputs{
		PackageName: packageName,
		CertSHA1:    strings.ToUpper(strings.ReplaceAll(certSHA1, ":", "")),
	}
	in.DatabaseURL = xmlStringValue(corpus, "firebase_database_url")
	if in.DatabaseURL == "" {
		in.DatabaseURL = jsonStringValue(corpus, "firebase_database_url")
	}
	if in.DatabaseURL == "" {
		if m := firebaseURLRe.FindString(corpus); m != "" {
			in.DatabaseURL = m
		}
	}
	if v := xmlStringValue(corpus, "google_api_key"); v != "" {
		in.GoogleAPIKey = v
	} else if v := jsonStringValue(corpus, "current_key"); v != "" {
		in.GoogleAPIKey = v
	} else if m := googleAPIKeyRe.FindString(corpus); m != "" {
		in.GoogleAPIKey = m
	}
	if v := xmlStringValue(corpus, "gcm_defaultSenderId"); projectNumberRe.MatchString(v) {
		in.ProjectNumber = v
	}
	if in.ProjectNumber == "" {
		for _, key := range []string{"project_number", "current_project_number"} {
			if v := jsonStringValue(corpus, key); projectNumberRe.MatchString(v) {
				in.ProjectNumber = v
				break
			}
		}
	}
	in.GoogleAppID = xmlStringValue(corpus, "google_app_id")
	if in.GoogleAppID == "" {
		in.GoogleAppID = jsonStringValue(corpus, "mobilesdk_app_id")
	}
	if in.ProjectNumber == "" && in.GoogleAppID != "" {
		// google_app_id shape: 1:<project_number>:android:<hex>
		if parts := strings.Split(in.GoogleAppID, ":"); len(parts) >= 2 && projectNumberRe.MatchString(parts[1]) {
			in.ProjectNumber = parts[1]
		}
	}
	return in
}

func xmlStringValue(corpus, name string) string {
	re := regexp.MustCompile(`<string\s+name="` + regexp.QuoteMeta(name) + `"\s*>([^<]+)</string>`)
	if m := re.FindStringSubmatch(corpus); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func jsonStringValue(corpus, key string) string {
	re := regexp.MustCompile(`"` + regexp.QuoteMeta(key) + `"\s*:\s*"([^"]+)"`)
	if m := re.FindStringSubmatch(corpus); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// ValidateRTDBURL applies the SSRF host rules: https only, no userinfo, no
// port, bare host path, and a strict Firebase database host shape.
func ValidateRTDBURL(raw string) (host string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Port() != "" {
		return "", false
	}
	if u.Path != "" && u.Path != "/" {
		return "", false
	}
	host = strings.ToLower(u.Hostname())
	if rtdbHostRe.MatchString(host) || rtdbAltHostRe.MatchString(host) {
		return host, true
	}
	return "", false
}

func maskKey(key string) string {
	if len(key) < 9 {
		return ""
	}
	return key[:4] + "…" + key[len(key)-4:]
}

func defaultClient(proxyURL string) (*http.Client, error) {
	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
	}
	if strings.TrimSpace(proxyURL) != "" {
		u, err := url.Parse(strings.TrimSpace(proxyURL))
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h") {
			return nil, fmt.Errorf("invalid proxy URL %q", proxyURL)
		}
		transport.Proxy = http.ProxyURL(u)
	}
	return &http.Client{
		Timeout:       5 * time.Second,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

type httpResult struct {
	status    int
	body      []byte
	truncated bool
	err       error
}

func doBounded(ctx context.Context, client *http.Client, req *http.Request) httpResult {
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return httpResult{err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return httpResult{status: resp.StatusCode, err: err}
	}
	truncated := len(body) > maxBodyBytes
	if truncated {
		body = body[:maxBodyBytes]
	}
	return httpResult{status: resp.StatusCode, body: body, truncated: truncated}
}

// Run executes the enabled probes. It never returns an error; failures are
// recorded in the result (status probe_error / per-probe classification).
func Run(ctx context.Context, in Inputs, opts Options) *types.OnlineProbeResult {
	res := &types.OnlineProbeResult{
		Enabled:       true,
		Status:        "ok",
		DatabaseURL:   in.DatabaseURL,
		ProjectNumber: in.ProjectNumber,
		GoogleAppID:   in.GoogleAppID,
		PackageName:   in.PackageName,
		APIKeyPresent: in.GoogleAPIKey != "",
		APIKeyMasked:  maskKey(in.GoogleAPIKey),
	}
	if in.DatabaseURL == "" && in.GoogleAPIKey == "" {
		res.Status = "not_configured"
		return res
	}
	client := opts.HTTPClient
	if client == nil {
		var err error
		client, err = defaultClient(opts.ProxyURL)
		if err != nil {
			res.Status = "probe_error"
			res.Errors = append(res.Errors, err.Error())
			return res
		}
	}
	if in.DatabaseURL != "" {
		probeRTDB(ctx, client, in, opts, res)
	}
	if in.GoogleAPIKey != "" && in.ProjectNumber != "" {
		probeRemoteConfig(ctx, client, in, opts, res)
	}
	if len(res.Errors) > 0 && res.RTDB == nil && res.RemoteConfig == nil {
		res.Status = "probe_error"
	}
	return res
}

func probeRTDB(ctx context.Context, client *http.Client, in Inputs, opts Options, res *types.OnlineProbeResult) {
	host, valid := ValidateRTDBURL(in.DatabaseURL)
	displayURL := in.DatabaseURL
	if valid && opts.RTDBBaseURL == "" {
		displayURL = "https://" + host + "/.json?shallow=true"
	}
	rt := &types.OnlineRTDBResult{URL: displayURL, Classification: "probe_error"}
	res.RTDB = rt
	if !valid {
		res.Errors = append(res.Errors, "rtdb: database URL rejected by SSRF host validation")
		return
	}
	endpoint := "https://" + host + "/.json?shallow=true"
	if opts.RTDBBaseURL != "" {
		endpoint = strings.TrimRight(opts.RTDBBaseURL, "/") + "/.json?shallow=true"
	}
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		res.Errors = append(res.Errors, "rtdb: "+err.Error())
		return
	}
	req.Header.Set("Accept", "application/json")
	out := doBounded(ctx, client, req)
	rt.StatusCode = out.status
	rt.Truncated = out.truncated
	if out.err != nil {
		res.Errors = append(res.Errors, "rtdb: "+out.err.Error())
		return
	}
	evidence := []string{"GET " + endpoint, fmt.Sprintf("HTTP %d", out.status)}
	switch {
	case out.status == http.StatusOK:
		trimmed := strings.TrimSpace(string(out.body))
		if trimmed == "null" || trimmed == "" || trimmed == "{}" {
			rt.Classification = "public_empty"
			res.Findings = append(res.Findings, types.OnlineProbeFinding{
				RuleID: "firebase.rtdb_public_empty", Kind: "vulnerability", Severity: "LOW",
				Title:       "Firebase RTDB allows public reads (empty database)",
				Description: "Unauthenticated shallow read succeeded but returned no data; rules still permit public access.",
				Evidence:    evidence,
			})
			return
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(out.body, &obj); err != nil || len(obj) == 0 {
			rt.Classification = "public_empty"
			res.Findings = append(res.Findings, types.OnlineProbeFinding{
				RuleID: "firebase.rtdb_public_empty", Kind: "vulnerability", Severity: "LOW",
				Title:       "Firebase RTDB allows public reads (empty database)",
				Description: "Unauthenticated read returned HTTP 200 without a usable JSON object.",
				Evidence:    evidence,
			})
			return
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		rt.Classification = "public_read"
		if len(keys) > 50 {
			rt.TopLevelKeys = keys[:50]
			rt.Truncated = true
		} else {
			rt.TopLevelKeys = keys
		}
		res.Findings = append(res.Findings, types.OnlineProbeFinding{
			RuleID: "firebase.rtdb_public_read", Kind: "vulnerability", Severity: "HIGH",
			Title:       "Firebase RTDB allows unauthenticated reads",
			Description: "Shallow unauthenticated GET returned top-level data; database rules permit public read access.",
			Evidence:    append(evidence, "top-level keys: "+strings.Join(rt.TopLevelKeys, ", ")),
		})
	case out.status == http.StatusUnauthorized || out.status == http.StatusForbidden:
		rt.Classification = "auth_required"
		res.Findings = append(res.Findings, types.OnlineProbeFinding{
			RuleID: "firebase.rtdb_auth_required", Kind: "inventory", Severity: "INFO",
			Title:       "Firebase RTDB requires authentication",
			Description: "Unauthenticated read was rejected; the static database URL finding is downgraded to INFO.",
			Evidence:    evidence,
		})
	case out.status == 423: // Firebase "database locked": reads are denied.
		rt.Classification = "locked"
		res.Findings = append(res.Findings, types.OnlineProbeFinding{
			RuleID: "firebase.rtdb_locked", Kind: "inventory", Severity: "INFO",
			Title:       "Firebase RTDB is locked",
			Description: "Unauthenticated read returned HTTP 423 (locked database); the static database URL finding is downgraded to INFO.",
			Evidence:    evidence,
		})
	case out.status == http.StatusNotFound:
		rt.Classification = "not_found"
		res.Findings = append(res.Findings, types.OnlineProbeFinding{
			RuleID: "firebase.rtdb_not_found", Kind: "inventory", Severity: "INFO",
			Title:       "Firebase RTDB not found",
			Description: "Database host answered 404 (removed or inactive); the static database URL finding is downgraded to INFO.",
			Evidence:    evidence,
		})
	default:
		res.Errors = append(res.Errors, fmt.Sprintf("rtdb: unexpected HTTP %d", out.status))
	}
}

func probeRemoteConfig(ctx context.Context, client *http.Client, in Inputs, opts Options, res *types.OnlineProbeResult) {
	base := opts.RemoteConfigBase
	if base == "" {
		base = defaultRemoteConfigBase
	}
	rc := &types.OnlineRemoteConfigResult{}
	res.RemoteConfig = rc
	body, _ := json.Marshal(map[string]string{
		"appId":           in.GoogleAppID,
		"appInstanceId":   "0000000000000000000000",
		"packageName":     in.PackageName,
		"platformVersion": "34",
		"sdkVersion":      "21.6.0",
	})
	endpoint := fmt.Sprintf("%s/v1/projects/%s/namespaces/firebase:fetch?key=%s",
		strings.TrimRight(base, "/"), url.PathEscape(in.ProjectNumber), url.QueryEscape(in.GoogleAPIKey))
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		res.Errors = append(res.Errors, "remote_config: "+err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if in.PackageName != "" {
		req.Header.Set("X-Android-Package", in.PackageName)
	}
	if in.CertSHA1 != "" {
		req.Header.Set("X-Android-Cert", in.CertSHA1)
	}
	out := doBounded(ctx, client, req)
	rc.StatusCode = out.status
	rc.Truncated = out.truncated
	if out.err != nil {
		res.Errors = append(res.Errors, "remote_config: "+out.err.Error())
		return
	}
	if out.status != http.StatusOK {
		res.Findings = append(res.Findings, types.OnlineProbeFinding{
			RuleID: "firebase.remote_config_unavailable", Kind: "inventory", Severity: "INFO",
			Title:       "Firebase Remote Config unavailable",
			Description: fmt.Sprintf("Remote Config fetch returned HTTP %d; no live configuration evidence.", out.status),
			Evidence:    []string{fmt.Sprintf("POST %s/v1/projects/%s/namespaces/firebase:fetch", strings.TrimRight(base, "/"), in.ProjectNumber), fmt.Sprintf("HTTP %d", out.status)},
		})
		return
	}
	var parsed struct {
		State           string            `json:"state"`
		TemplateVersion json.RawMessage   `json:"templateVersion"`
		Entries         map[string]string `json:"entries"`
	}
	if err := json.Unmarshal(out.body, &parsed); err != nil {
		res.Errors = append(res.Errors, "remote_config: parse: "+err.Error())
		return
	}
	rc.State = parsed.State
	if len(parsed.TemplateVersion) > 0 {
		rc.TemplateVersion = strings.Trim(string(parsed.TemplateVersion), `"`)
	}
	rc.Entries = parsed.Entries
	rc.TotalEntries = len(parsed.Entries)
	findings, iocs := AnalyzeEntries(parsed.Entries)
	res.Findings = append(res.Findings, findings...)
	res.IOCs = append(res.IOCs, iocs...)
	res.Findings = append(res.Findings, types.OnlineProbeFinding{
		RuleID: "firebase.remote_config_fetched", Kind: "inventory", Severity: "INFO",
		Title:       "Firebase Remote Config fetched live",
		Description: fmt.Sprintf("Fetched %d Remote Config entries (state %q, templateVersion %s).", rc.TotalEntries, rc.State, rc.TemplateVersion),
		Evidence:    []string{fmt.Sprintf("%d entries", rc.TotalEntries)},
	})
}

// AnalyzeEntries applies the secondary Remote Config scoring rules and
// extracts external IOC hosts (Google-operated hosts are context, not IOCs).
func AnalyzeEntries(entries map[string]string) ([]types.OnlineProbeFinding, []string) {
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var findings []types.OnlineProbeFinding
	iocSet := map[string]struct{}{}
	payloadKeys, secretKeys, dynamicKeys := []string{}, []string{}, []string{}
	for _, key := range keys {
		value := entries[key]
		if payloadURLRe.MatchString(value) || ipv4Re.MatchString(value) {
			payloadKeys = append(payloadKeys, key)
		}
		for _, sp := range secretPatterns {
			if sp.re.MatchString(value) {
				secretKeys = append(secretKeys, key)
				break
			}
		}
		urls := urlRe.FindAllString(value, -1)
		external := []string{}
		for _, raw := range urls {
			u, err := url.Parse(raw)
			if err != nil || u.Host == "" {
				continue
			}
			host := strings.ToLower(u.Hostname())
			if !isGoogleHost(host) {
				external = append(external, raw)
				iocSet[host] = struct{}{}
			}
		}
		if dynamicKeyRe.MatchString(key) && len(external) > 0 {
			dynamicKeys = append(dynamicKeys, key)
		}
	}
	if len(payloadKeys) > 0 {
		findings = append(findings, types.OnlineProbeFinding{
			RuleID: "firebase.remote_config_payload_url", Kind: "malware", Severity: "HIGH",
			Title:       "Remote Config points at a downloadable payload",
			Description: "Live Remote Config values reference executable payload URLs or bare IP endpoints; a server-side value flip can deliver code without an app update.",
			Evidence:    []string{"keys: " + strings.Join(payloadKeys, ", ")},
		})
	}
	if len(secretKeys) > 0 {
		findings = append(findings, types.OnlineProbeFinding{
			RuleID: "firebase.remote_config_secret_leak", Kind: "vulnerability", Severity: "HIGH",
			Title:       "Secrets exposed in live Remote Config",
			Description: "Live Remote Config values contain recognizable credential material readable by any client that can fetch the config.",
			Evidence:    []string{"keys: " + strings.Join(secretKeys, ", ")},
		})
	}
	if len(dynamicKeys) > 0 {
		findings = append(findings, types.OnlineProbeFinding{
			RuleID: "firebase.remote_config_dynamic_url", Kind: "malware", Severity: "MEDIUM",
			Title:       "Remote-controlled dynamic URL in Remote Config",
			Description: "Gate/redirect-style Remote Config keys carry external URLs outside Google-operated hosts; destinations can be changed server-side per audience.",
			Evidence:    []string{"keys: " + strings.Join(dynamicKeys, ", ")},
		})
	}
	iocs := make([]string, 0, len(iocSet))
	for host := range iocSet {
		iocs = append(iocs, host)
	}
	sort.Strings(iocs)
	return findings, iocs
}

// APIInputs mirrors the /api/firebase-probe JSON contract shared by the
// Netlify Function and the local analyzer web server.
type APIInputs struct {
	DBURL         string `json:"dbUrl"`
	APIKey        string `json:"apiKey"`
	ProjectNumber string `json:"projectNumber"`
	AppID         string `json:"appId"`
	PackageName   string `json:"packageName"`
	CertSHA1      string `json:"certSha1"`
}

// RunAPI executes the probe for APIInputs and normalizes the outcome to
// the wire contract: {rtdb:{status,httpStatus,keys,truncated},
// remoteConfig:{status,httpStatus,state,templateVersion,totalEntries,
// truncated,entries,extractedUrls}}.
var apiKeyAPIRe = regexp.MustCompile(`^AIza[0-9A-Za-z_-]{20,60}$`)

func RunAPI(ctx context.Context, api APIInputs, opts Options) map[string]any {
	// Contract-level input hygiene (mirrors the Netlify Function): invalid
	// shapes are dropped to null results instead of reaching the network.
	if api.DBURL != "" {
		if _, ok := ValidateRTDBURL(api.DBURL); !ok {
			api.DBURL = ""
		}
	}
	if !apiKeyAPIRe.MatchString(api.APIKey) || !projectNumberRe.MatchString(api.ProjectNumber) {
		api.APIKey, api.ProjectNumber = "", ""
	}
	in := Inputs{
		DatabaseURL:   api.DBURL,
		GoogleAPIKey:  api.APIKey,
		ProjectNumber: api.ProjectNumber,
		GoogleAppID:   api.AppID,
		PackageName:   api.PackageName,
		CertSHA1:      api.CertSHA1,
	}
	res := Run(ctx, in, opts)
	out := map[string]any{"rtdb": nil, "remoteConfig": nil}
	if res.RTDB != nil {
		status := res.RTDB.Classification
		if status == "probe_error" {
			status = "probe_error"
		}
		if res.RTDB.Classification == "locked" {
			status = "locked"
		}
		keys := res.RTDB.TopLevelKeys
		if keys == nil {
			keys = []string{}
		}
		out["rtdb"] = map[string]any{
			"status":     status,
			"httpStatus": res.RTDB.StatusCode,
			"keys":       keys,
			"truncated":  res.RTDB.Truncated,
		}
	}
	if res.RemoteConfig != nil {
		rc := res.RemoteConfig
		if rc.StatusCode == http.StatusOK {
			entries := map[string]string{}
			urlsSet := map[string]struct{}{}
			keys := make([]string, 0, len(rc.Entries))
			for k := range rc.Entries {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				v := rc.Entries[k]
				for _, m := range urlRe.FindAllString(v, -1) {
					urlsSet[m] = struct{}{}
				}
			}
			previewKeys := keys
			truncated := rc.Truncated
			if len(previewKeys) > 15 {
				previewKeys = previewKeys[:15]
				truncated = true
			}
			for _, k := range previewKeys {
				v := rc.Entries[k]
				if len(v) > 200 {
					v = v[:200] + "…"
				}
				entries[k] = v
			}
			urls := make([]string, 0, len(urlsSet))
			for u := range urlsSet {
				urls = append(urls, u)
			}
			sort.Strings(urls)
			if len(urls) > 30 {
				urls = urls[:30]
			}
			out["remoteConfig"] = map[string]any{
				"status":          "fetched",
				"httpStatus":      rc.StatusCode,
				"state":           rc.State,
				"templateVersion": rc.TemplateVersion,
				"totalEntries":    rc.TotalEntries,
				"truncated":       truncated,
				"entries":         entries,
				"extractedUrls":   urls,
			}
		} else {
			out["remoteConfig"] = map[string]any{
				"status":     "unavailable",
				"httpStatus": rc.StatusCode,
			}
		}
	}
	return out
}

func isGoogleHost(host string) bool {
	if host == "google.com" || strings.HasSuffix(host, ".google.com") {
		return true
	}
	for _, suffix := range []string{".googleapis.com", ".firebaseio.com", ".firebasedatabase.app", ".gstatic.com", ".googleusercontent.com"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}
