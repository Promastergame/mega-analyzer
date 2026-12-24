// Moved out of the monolithic web_ui.go. See doc.go for the package map.

package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"mega-analyzer/pkg/internal/evidencegraph"
)

// handleEvidence serves /api/evidence/.
func (s *Server) handleEvidence(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/evidence/")
	jobsMu.Lock()
	job, ok := jobs[id]
	jobsMu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	graph, err := job.evidenceGraph()
	if err != nil {
		http.Error(w, "result not available", http.StatusNotFound)
		return
	}
	nodeID := strings.TrimSpace(r.URL.Query().Get("node"))
	filePath := strings.TrimSpace(r.URL.Query().Get("file"))
	w.Header().Set("Content-Type", "application/json")
	if nodeID == "" && filePath == "" {
		json.NewEncoder(w).Encode(graph)
		return
	}
	chain, err := evidencegraph.Query(graph, nodeID, filePath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(chain)
}

// serveReportFile streams a generated report from disk. The handlers used to
// read the whole file per request (hundreds of MB for a full analysis.json);
// an *os.File is an io.ReadSeeker, so ServeContent answers ranges and
// conditional requests without buffering. Headers the caller set first stay.
func serveReportFile(w http.ResponseWriter, r *http.Request, path, name string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	http.ServeContent(w, r, name, info.ModTime(), file)
	return true
}

// handleResult serves /api/result/.
func (s *Server) handleResult(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/result/")
	jobsMu.Lock()
	job, ok := jobs[id]
	jobsMu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	job.mu.Lock()
	done := job.done
	job.mu.Unlock()
	if !done {
		http.Error(w, "still running", http.StatusAccepted)
		return
	}
	path := filepath.Join(job.outDir, "analysis.json")
	w.Header().Set("Content-Type", "application/json")
	if !serveReportFile(w, r, path, "analysis.json") {
		http.Error(w, "result not available", http.StatusNotFound)
	}
}

// handleReport serves /api/report/.
func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/report/")
	jobsMu.Lock()
	job, ok := jobs[id]
	jobsMu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// ?dl=1 → download; default → open inline in browser
	// Generated reports keep their interactive viewer but receive an opaque
	// origin. Even a missed HTML injection cannot call the analyzer's APIs.
	// allow-modals is what lets the viewer's Print button reach window.print().
	w.Header().Set("Content-Security-Policy", "sandbox allow-scripts allow-downloads allow-modals; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' data: blob:; font-src 'self' data: blob:; connect-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.URL.Query().Get("dl") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="report-%s.html"`, id))
	} else {
		w.Header().Set("Content-Disposition", `inline`)
	}
	if !serveReportFile(w, r, filepath.Join(job.outDir, "REPORT.html"), "REPORT.html") {
		http.Error(w, "report not available", http.StatusNotFound)
	}
}
