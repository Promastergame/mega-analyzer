package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

var resultGraphJSON = `{
  "timestamp": "2026-12-05T01:02:03Z",
  "files": {"a.smali": {"path": "a.smali", "matches": [{"text": "` + strings.Repeat("x", 1<<16) + `"}]}},
  "evidence_graph": {"version": "1", "nodes": [{"id": "n1", "kind": "finding", "label": "Lure"}, {"id": "n2", "kind": "artifact", "label": "payload"}], "edges": [{"from": "n1", "relation": "supported_by", "to": "n2"}]},
  "findings": []
}`

func resultJob(t *testing.T) *scanJob {
	t.Helper()
	job := artifactJob(t, true)
	if err := os.WriteFile(filepath.Join(job.outDir, "analysis.json"), []byte(resultGraphJSON), 0600); err != nil {
		t.Fatal(err)
	}
	return job
}

// The graph view parses analysis.json once per job and then serves the cached
// graph; the other sections of the file are never materialised.
func TestEvidenceGraphIsDecodedOnce(t *testing.T) {
	job := resultJob(t)
	var first, second strings.Builder
	for i, out := range []*strings.Builder{&first, &second} {
		w := httptest.NewRecorder()
		(&Server{}).handleEvidence(w, httptest.NewRequest("GET", "/api/evidence/"+job.id, nil))
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("request %d: %d %s", i, w.Code, w.Header())
		}
		out.WriteString(w.Body.String())
	}
	if first.String() == "" || first.String() != second.String() {
		t.Fatalf("cached graph differs from the first response:\n%s\n%s", first.String(), second.String())
	}
	var graph types.EvidenceGraph
	if err := json.Unmarshal([]byte(first.String()), &graph); err != nil || len(graph.Nodes) != 2 || len(graph.Edges) != 1 {
		t.Fatalf("graph response: %v %s", err, first.String())
	}
	job.mu.Lock()
	loaded := job.evidenceLoaded
	job.mu.Unlock()
	if !loaded {
		t.Fatal("graph was not cached on the job")
	}

	w := httptest.NewRecorder()
	(&Server{}).handleEvidence(w, httptest.NewRequest("GET", "/api/evidence/"+job.id+"?node=n1", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "n2") {
		t.Fatalf("node query: %d %s", w.Code, w.Body.String())
	}
}

func TestDecodeEvidenceGraph(t *testing.T) {
	graph, err := decodeEvidenceGraph([]byte(resultGraphJSON))
	if err != nil || graph == nil || len(graph.Nodes) != 2 {
		t.Fatalf("decode: %v %+v", err, graph)
	}
	if graph, err = decodeEvidenceGraph([]byte(`{"files": {}, "findings": []}`)); err != nil || graph != nil {
		t.Fatalf("absent member must decode to a nil graph: %v %+v", err, graph)
	}
	if graph, err = decodeEvidenceGraph([]byte(`{"evidence_graph": null}`)); err != nil || graph != nil {
		t.Fatalf("null member must decode to a nil graph: %v %+v", err, graph)
	}
	if graph, err = decodeEvidenceGraph([]byte(`{"evidence_graph": {"version": "1", "nodes": [}`)); err == nil {
		t.Fatalf("truncated member decoded: %+v", graph)
	}
	if _, err = decodeEvidenceGraph([]byte(`[]`)); err == nil {
		t.Fatal("a non-object document must be rejected")
	}
}

// Reports stream from disk: a range request is answered from the middle of
// the file and the security headers of the inline viewer are kept.
func TestResultAndReportAreStreamedFromFile(t *testing.T) {
	job := resultJob(t)
	if err := os.WriteFile(filepath.Join(job.outDir, "REPORT.html"), []byte("<html>0123456789report</html>"), 0600); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	(&Server{}).handleResult(w, httptest.NewRequest("GET", "/api/result/"+job.id, nil))
	if w.Code != http.StatusOK || w.Body.String() != resultGraphJSON || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("result: %d %v", w.Code, w.Header())
	}

	w = httptest.NewRecorder()
	(&Server{}).handleResult(w, httptest.NewRequest("GET", "/api/result/"+job.id, nil))
	rangeReq := httptest.NewRequest("GET", "/api/result/"+job.id, nil)
	rangeReq.Header.Set("Range", "bytes=2-6")
	w = httptest.NewRecorder()
	(&Server{}).handleResult(w, rangeReq)
	if w.Code != http.StatusPartialContent || w.Body.String() != resultGraphJSON[2:7] {
		t.Fatalf("range: %d %q", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	(&Server{}).handleReport(w, httptest.NewRequest("GET", "/api/report/"+job.id+"?dl=1", nil))
	if w.Code != http.StatusOK || w.Body.String() != "<html>0123456789report</html>" {
		t.Fatalf("report: %d %q", w.Code, w.Body.String())
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "sandbox allow-scripts") || strings.Contains(csp, "allow-same-origin") ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" ||
		w.Header().Get("Content-Type") != "text/html; charset=utf-8" ||
		!strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("report headers: %v", w.Header())
	}

	missing := artifactJob(t, true)
	for name, handler := range map[string]func(http.ResponseWriter, *http.Request){
		"result": (&Server{}).handleResult,
		"report": (&Server{}).handleReport,
	} {
		w = httptest.NewRecorder()
		handler(w, httptest.NewRequest("GET", "/api/"+name+"/"+missing.id, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s without a file: %d", name, w.Code)
		}
	}
}
