package web

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"mega-analyzer/pkg/internal/onlineprobe"
)

// handleFirebaseProbe serves POST /api/firebase-probe: the same contract
// as the WASM site's Netlify Function, for reports opened from the local
// --web server. The report's "Check live (via proxy)" button posts the
// offline-extracted targets here; validation and limits live in
// onlineprobe.RunAPI.
func (s *Server) handleFirebaseProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if firebaseProbeRateLimited(r) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
		return
	}
	var in onlineprobe.APIInputs
	dec := json.NewDecoder(io.LimitReader(r.Body, 16384))
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	out := onlineprobe.RunAPI(r.Context(), in, onlineprobe.Options{})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

var firebaseProbeHits = struct {
	sync.Mutex
	byIP map[string][]time.Time
}{byIP: map[string][]time.Time{}}

func firebaseProbeRateLimited(r *http.Request) bool {
	ip := r.RemoteAddr
	now := time.Now()
	firebaseProbeHits.Lock()
	defer firebaseProbeHits.Unlock()
	hits := firebaseProbeHits.byIP[ip][:0]
	for _, t := range firebaseProbeHits.byIP[ip] {
		if now.Sub(t) < time.Minute {
			hits = append(hits, t)
		}
	}
	hits = append(hits, now)
	firebaseProbeHits.byIP[ip] = hits
	return len(hits) > 10
}
