package report

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"mega-analyzer/pkg/internal/types"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var telegramTokenIOC = regexp.MustCompile(`\b[0-9]{6,16}:[A-Za-z0-9_-]{30,50}\b`)

func iocCSV(v StaticIntelligenceView) string {
	var out bytes.Buffer
	w := csv.NewWriter(&out)
	w.Write([]string{"type", "value", "stage", "role", "source"})
	for _, x := range v.IOCs {
		row := []string{x.Type, x.Value, x.Stage, x.Role, x.Source}
		for i, s := range row {
			if strings.HasPrefix(s, "=") || strings.HasPrefix(s, "+") || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "@") {
				row[i] = "'" + s
			}
		}
		w.Write(row)
	}
	w.Flush()
	return out.String()
}

func stixID(kind, key string) string {
	// UUID v5, RFC 4122 DNS namespace, stable across repeated exports.
	ns := []byte{0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}
	h := sha1.New()
	h.Write(ns)
	h.Write([]byte("mega-analyzer:" + kind + ":" + key))
	b := h.Sum(nil)[:16]
	b[6] = (b[6] & 15) | 0x50
	b[8] = (b[8] & 63) | 0x80
	return fmt.Sprintf("%s--%x-%x-%x-%x-%x", kind, b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func iocSTIX(v StaticIntelligenceView, t time.Time) string {
	objects := []map[string]any{}
	refs := []string{}
	seen := map[string]bool{}
	if t.IsZero() {
		t = time.Unix(0, 0).UTC()
	}
	stamp := t.UTC().Format("2006-01-02T15:04:05.000Z")
	for _, x := range v.IOCs {
		kind := ""
		obj := map[string]any{"spec_version": "2.1"}
		switch x.Type {
		case "sha256":
			kind = "file"
			obj["hashes"] = map[string]string{"SHA-256": x.Value}
		case "certificate-sha256":
			kind = "x509-certificate"
			obj["hashes"] = map[string]string{"SHA-256": x.Value}
		case "domain":
			kind = "domain-name"
			obj["value"] = x.Value
		case "ip_address":
			kind = "ipv4-addr"
			if strings.Contains(x.Value, ":") {
				kind = "ipv6-addr"
			}
			obj["value"] = x.Value
		case "url":
			kind = "url"
			obj["value"] = x.Value
		case "android-package":
			kind = "software"
			obj["name"] = x.Value
		case "telegram-token":
			kind = "artifact"
			obj["mime_type"] = "text/plain"
			obj["payload_bin"] = base64.StdEncoding.EncodeToString([]byte(x.Value))
			obj["x_mega_kind"] = "telegram-token"
		default:
			continue
		}
		id := stixID(kind, x.Value)
		if seen[id] {
			continue
		}
		seen[id] = true
		obj["type"], obj["id"] = kind, id
		obj["x_mega_stage"], obj["x_mega_role"], obj["x_mega_source"] = x.Stage, x.Role, x.Source
		objects = append(objects, obj)
		refs = append(refs, id)
	}
	if len(refs) > 0 {
		objects = append(objects, map[string]any{"type": "observed-data", "spec_version": "2.1", "id": stixID("observed-data", strings.Join(refs, "|")), "created": stamp, "modified": stamp, "first_observed": stamp, "last_observed": stamp, "number_observed": 1, "object_refs": refs, "x_mega_observation": "Static file references; execution and network traffic not observed"})
	}
	b, _ := json.MarshalIndent(map[string]any{"type": "bundle", "id": stixID("bundle", strings.Join(refs, "|")), "objects": objects}, "", "  ")
	return string(b)
}

func yaraDraft(v StaticIntelligenceView) string {
	sha := v.Fingerprint.ArtifactSHA256
	if len(sha) != 64 {
		return "// No original APK SHA-256 available; YARA draft cannot be generated.\n"
	}
	markers := []string{}
	for _, x := range v.IOCs {
		if x.Type == "android-package" || x.Type == "telegram-token" || x.Type == "domain" && strings.Contains(x.Role, "C2 / Exfil") {
			if len(x.Value) >= 6 && len(x.Value) < 256 && !slices.Contains(markers, x.Value) {
				markers = append(markers, x.Value)
			}
		}
	}
	slices.Sort(markers)
	if len(markers) > 16 {
		markers = markers[:16]
	}
	var out strings.Builder
	out.WriteString("// DRAFT: review and validate on a benign corpus before deployment.\n// Exact SHA-256 matches the APK; string branch targets unpacked DEX/resources.\nimport \"hash\"\n\nrule Mega_Static_" + sha[:16] + " {\n  meta:\n    description = \"Static APK triage draft\"\n    sample_sha256 = \"" + sha + "\"\n")
	if len(markers) >= 2 {
		out.WriteString("  strings:\n")
		for i, m := range markers {
			fmt.Fprintf(&out, "    $m%d = %s ascii wide\n", i, strconv.Quote(m))
		}
	}
	out.WriteString("  condition:\n    hash.sha256(0, filesize) == \"" + sha + "\"")
	if len(markers) >= 2 {
		out.WriteString(" or (filesize < 100MB and 2 of ($m*))")
	}
	out.WriteString("\n}\n")
	return out.String()
}

func intelligenceExports(v StaticIntelligenceView, t time.Time) map[string]string {
	j, _ := json.MarshalIndent(v, "", "  ")
	f, _ := json.MarshalIndent(v.Fingerprint, "", "  ")
	return map[string]string{"IOC.json": string(j), "IOC.csv": iocCSV(v), "IOC.stix.json": iocSTIX(v, t), "DRAFT.yar": yaraDraft(v), "FINGERPRINT.json": string(f)}
}

// The fingerprint lookup is bounded: a report set written inside a large tree
// (a repository root with dependency folders) used to list every grandchild
// directory through slow directory queries and cost tens of seconds per report.
const (
	maxFingerprintSiblings   = 64
	maxFingerprintCandidates = 512
)

// siblingFingerprintPaths lists fingerprints of other report sets next to dir:
// direct siblings and one level deeper. Siblings are visited newest first, so a
// truncated walk keeps the analyses a reviewer is most likely to compare with.
func siblingFingerprintPaths(dir string) []string {
	base := filepath.Dir(filepath.Clean(dir))
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	type sibling struct {
		path     string
		modified time.Time
	}
	siblings := make([]sibling, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		modified := time.Time{}
		if info, err := entry.Info(); err == nil {
			modified = info.ModTime()
		}
		siblings = append(siblings, sibling{filepath.Join(base, entry.Name()), modified})
	}
	slices.SortFunc(siblings, func(a, b sibling) int {
		if a.modified.Equal(b.modified) {
			return strings.Compare(a.path, b.path)
		}
		if a.modified.After(b.modified) {
			return -1
		}
		return 1
	})

	var paths []string
	budget := maxFingerprintCandidates
	hasFingerprint := func(set string) bool {
		if budget <= 0 {
			return false
		}
		budget--
		info, err := os.Stat(filepath.Join(set, "FINGERPRINT.json"))
		return err == nil && info.Mode().IsRegular()
	}
	for i, sibling := range siblings {
		if hasFingerprint(sibling.path) {
			paths = append(paths, filepath.Join(sibling.path, "FINGERPRINT.json"))
		}
		if i >= maxFingerprintSiblings || budget <= 0 {
			continue
		}
		children, err := os.ReadDir(sibling.path)
		if err != nil {
			continue
		}
		for _, child := range children {
			if !child.IsDir() {
				continue
			}
			if set := filepath.Join(sibling.path, child.Name()); hasFingerprint(set) {
				paths = append(paths, filepath.Join(set, "FINGERPRINT.json"))
			}
		}
	}
	slices.Sort(paths)
	return paths
}

func compareFingerprint(v *CampaignFingerprint, dir string) {
	if len(v.Features) == 0 {
		return
	}
	paths := siblingFingerprintPaths(dir)
	if len(paths) > 200 {
		paths = paths[len(paths)-200:]
	}
	for _, p := range paths {
		if filepath.Clean(filepath.Dir(p)) == filepath.Clean(dir) {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		var old CampaignFingerprint
		err = json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&old)
		f.Close()
		if err != nil || old.ArtifactSHA256 == v.ArtifactSHA256 || old.Version != v.Version {
			continue
		}
		if v.SHA256 != "" && old.SHA256 == v.SHA256 {
			v.Matches = append(v.Matches, "Same structural fingerprint: "+old.ArtifactSHA256)
			continue
		}
		if v.ResourceBuilderSHA256 != "" && old.ResourceBuilderSHA256 == v.ResourceBuilderSHA256 {
			v.Matches = append(v.Matches, "Matching resource builder profile (heuristic structural similarity): "+old.ArtifactSHA256)
		}
		for _, a := range v.LureAssets {
			for _, b := range old.LureAssets {
				if a.SHA256 == b.SHA256 && a.SHA256 != "" {
					v.Matches = append(v.Matches, "Matching asset SHA-256: "+a.Path+" = "+b.Path+" · "+old.ArtifactSHA256)
				}
			}
		}
	}
	slices.Sort(v.Matches)
	v.Matches = slices.Compact(v.Matches)
}

func generateIntelligenceExports(r *types.AnalysisResult, dir string) (StaticIntelligenceView, error) {
	v := buildStaticIntelligence(r, NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators())
	err := WriteIntelligenceExports(r, dir, &v)
	return v, err
}

// WriteIntelligenceExports writes the IOC sidecars from a caller-provided
// view. Report sets can share one already-built view across Markdown, JSON
// and HTML instead of rescanning every analyzed file for each exporter.
func WriteIntelligenceExports(r *types.AnalysisResult, dir string, v *StaticIntelligenceView) error {
	if r == nil || v == nil {
		return nil
	}
	compareFingerprint(&v.Fingerprint, dir)
	for name, content := range intelligenceExports(*v, r.Timestamp) {
		if err := writeReportFile(dir, name, func(w io.Writer) error { _, err := io.WriteString(w, content); return err }); err != nil {
			return err
		}
	}
	return nil
}
