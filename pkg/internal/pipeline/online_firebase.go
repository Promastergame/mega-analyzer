package pipeline

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/onlineprobe"
	"mega-analyzer/pkg/internal/types"
)

// runOnlineFirebaseProbe executes the opt-in live Firebase checks after
// static post-processing. It is gated on the --online-firebase flag and
// never runs in the WASM build; probe failures only record errors and
// leave static findings untouched (except the documented downgrade of the
// static firebase_db_url finding when the live database proves restricted
// or gone).
func (p *Pipeline) runOnlineFirebaseProbe(ctx context.Context, targetDir string) {
	if p.result == nil {
		return
	}
	corpus := p.firebaseCorpus(targetDir)
	certSHA1 := ""
	if p.result.Run != nil && p.result.Run.APKSigning != nil {
		for _, cert := range p.result.Run.APKSigning.Certificates {
			if cert.SHA1 != "" {
				certSHA1 = cert.SHA1
				break
			}
		}
	}
	inputs := onlineprobe.Extract(corpus, p.result.AppPackage, certSHA1)
	// Extraction is always offline and feeds the report's live-check
	// button (WASM site proxies through a Netlify Function, the local
	// --web server serves the same endpoint). The in-process live probe
	// stays native-only and flag-gated.
	if inputs.DatabaseURL != "" || inputs.GoogleAPIKey != "" {
		p.result.FirebaseProbeTargets = &types.FirebaseProbeTargets{
			DBURL:         inputs.DatabaseURL,
			APIKey:        inputs.GoogleAPIKey,
			ProjectNumber: inputs.ProjectNumber,
			AppID:         inputs.GoogleAppID,
			PackageName:   inputs.PackageName,
			CertSHA1:      inputs.CertSHA1,
		}
	}
	if p.config == nil || !p.config.OnlineFirebase || runtime.GOOS == "js" {
		return
	}
	res := onlineprobe.Run(ctx, inputs, onlineprobe.Options{ProxyURL: p.config.OnlineProxy})
	p.result.OnlineProbe = res

	for _, f := range res.Findings {
		kind := finding.KindInventory
		switch f.Kind {
		case "vulnerability":
			kind = finding.KindVulnerability
		case "malware":
			kind = finding.KindMalware
		}
		p.result.Findings = append(p.result.Findings, finding.FromLegacy(finding.LegacyInput{
			RuleID:      f.RuleID,
			Detector:    "online_firebase_probe",
			Kind:        kind,
			Category:    "firebase_live_probe",
			Title:       f.Title,
			Description: f.Description,
			Severity:    strings.ToLower(f.Severity),
			Confidence:  0.95,
			Evidence:    strings.Join(f.Evidence, "; "),
			Location:    finding.Location{File: "online/firebase_probe.json"},
		}))
	}

	// Verified restricted/gone database: the static URL-presence finding
	// overstated risk, so downgrade it to INFO with the live reason.
	if res.RTDB != nil && (res.RTDB.Classification == "auth_required" || res.RTDB.Classification == "not_found" || res.RTDB.Classification == "locked") {
		note := " Verified restricted (HTTP 401/403)."
		if res.RTDB.Classification == "not_found" {
			note = " Database not found (HTTP 404)."
		}
		if res.RTDB.Classification == "locked" {
			note = " Database locked (HTTP 423)."
		}
		for i := range p.result.Findings {
			if p.result.Findings[i].RuleID == "secret_firebase_db_url" {
				p.result.Findings[i].Severity = "info"
				p.result.Findings[i].Description += note
			}
		}
	}
}

// firebaseCorpus gathers bounded text the probe extracts parameters from:
// resource strings, google-services.json, the manifest source and
// Firebase-related match evidence.
func (p *Pipeline) firebaseCorpus(targetDir string) string {
	var b strings.Builder
	readBounded := func(path string) {
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 1<<20))
		if err == nil {
			b.Write(data)
			b.WriteByte('\n')
		}
	}
	if targetDir != "" {
		readBounded(filepath.Join(targetDir, "res", "values", "strings.xml"))
		readBounded(filepath.Join(targetDir, "assets", "google-services.json"))
		readBounded(filepath.Join(targetDir, "google-services.json"))
	}
	added := 0
	for path, file := range p.result.Files {
		if file == nil {
			continue
		}
		if file.XMLData != nil && file.XMLData.ManifestSource != "" {
			b.WriteString(file.XMLData.ManifestSource)
			b.WriteByte('\n')
		}
		lower := strings.ToLower(path)
		if !strings.Contains(lower, "strings") && !strings.Contains(lower, "google-services") {
			continue
		}
		for _, m := range file.Matches {
			if added >= 200 {
				break
			}
			text := m.Text
			if len(text) > 4096 {
				text = text[:4096]
			}
			if text != "" {
				b.WriteString(text)
				b.WriteByte('\n')
				added++
			}
		}
	}
	return b.String()
}
