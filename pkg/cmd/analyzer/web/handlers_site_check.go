package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var siteCheckScheme = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*:`)

// Only URL syntax is checked here. Target DNS and inspection belong to the
// configured service; this process never makes requests to the target.
func normalizeSiteCheckURL(value string) (*url.URL, error) {
	if len(value) > 2048 || strings.TrimSpace(value) == "" {
		return nil, errors.New("invalid_url")
	}
	value = strings.TrimSpace(value)
	if !siteCheckScheme.MatchString(value) {
		value = "https://" + value
	}
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Opaque != "" || u.Hostname() == "" || (u.Port() != "" && u.Port() != "80" && u.Port() != "443") {
		return nil, errors.New("invalid_url")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.Is4In6() {
			return nil, errors.New("blocked_address")
		}
	} else {
		if !strings.Contains(host, ".") {
			return nil, errors.New("blocked_address")
		}
		for _, suffix := range []string{"localhost", "local", "internal", "lan", "home", "test", "invalid", "example", "onion"} {
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return nil, errors.New("blocked_address")
			}
		}
	}
	return u, nil
}

func siteCheckJSON(w http.ResponseWriter, status int, data []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func siteCheckError(w http.ResponseWriter, status int, code string) {
	data, _ := json.Marshal(map[string]string{"error": code})
	siteCheckJSON(w, status, data)
}

func (s *Server) handleSiteCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		siteCheckError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if s.opts.SiteCheckBackendURL == "" {
		siteCheckError(w, http.StatusServiceUnavailable, "remote_backend_required")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		siteCheckError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		return
	}
	var input struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(body, &input) != nil {
		siteCheckError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	target, err := normalizeSiteCheckURL(input.URL)
	if err != nil {
		siteCheckError(w, http.StatusBadRequest, err.Error())
		return
	}
	target.Fragment = ""
	select {
	case s.siteCheckSlots <- struct{}{}:
		defer func() { <-s.siteCheckSlots }()
	default:
		siteCheckError(w, http.StatusTooManyRequests, "busy")
		return
	}
	body, _ = json.Marshal(map[string]string{"url": target.String()})
	// The path is one of two exact router entries. No incoming headers, cookies,
	// authentication, query strings or extra JSON fields reach the service.
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.opts.SiteCheckBackendURL+r.URL.Path, bytes.NewReader(body))
	if err != nil {
		siteCheckError(w, http.StatusBadGateway, "remote_backend_unavailable")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := s.siteCheckClient.Do(req)
	if err != nil {
		siteCheckError(w, http.StatusBadGateway, "remote_backend_unavailable")
		return
	}
	defer response.Body.Close()
	if !strings.Contains(strings.ToLower(response.Header.Get("Content-Type")), "application/json") {
		siteCheckError(w, http.StatusBadGateway, "remote_backend_unavailable")
		return
	}
	const limit = 6 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	var result map[string]json.RawMessage
	if err != nil || len(data) > limit || json.Unmarshal(data, &result) != nil || result == nil || response.StatusCode < 200 || response.StatusCode >= 300 && response.StatusCode < 400 {
		siteCheckError(w, http.StatusBadGateway, "remote_backend_unavailable")
		return
	}
	siteCheckJSON(w, response.StatusCode, data)
}
