package pipeline

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

type opaqueClusterFile struct {
	path    string
	size    int64
	entropy float64
	sampled int
}

// Scan only generated-looking candidate paths, with bounded samples and a
// global budget. This also covers small res/*.bin that payload recovery's
// large-asset inventory deliberately omits.
func opaquePayloadClusterFindings(result *types.AnalysisResult, items []finding.Finding) []finding.Finding {
	root, err := os.OpenRoot(result.TargetDir)
	if err != nil {
		return nil
	}
	defer root.Close()
	groups := map[string][]opaqueClusterFile{}
	budget, visited := 16<<20, 0
	for _, base := range []string{"assets", "res"} {
		_ = fs.WalkDir(root.FS(), base, func(name string, entry fs.DirEntry, err error) error {
			visited++
			if visited > 20000 || budget <= 0 {
				return fs.SkipAll
			}
			if err != nil || entry.Type()&os.ModeSymlink != 0 || entry.IsDir() {
				return nil
			}
			group := opaqueClusterGroup(name)
			if group == "" {
				return nil
			}
			f, err := root.Open(name)
			if err != nil {
				return nil
			}
			defer f.Close()
			info, err := f.Stat()
			if err != nil || !info.Mode().IsRegular() || info.Size() < 1024 || budget < 3072 {
				return nil
			}
			chunk := min(int64(16<<10), info.Size()/3, int64(budget/3))
			minEntropy, sampled := 8.0, 0
			for i, offset := range []int64{0, (info.Size() - chunk) / 2, info.Size() - chunk} {
				data := make([]byte, int(chunk))
				n, readErr := f.ReadAt(data, offset)
				budget -= n
				if readErr != nil && readErr != io.EOF || n != len(data) || i == 0 && recognizedOpaqueFormat(data) {
					return nil
				}
				sampled += n
				minEntropy = min(minEntropy, opaqueByteEntropy(data))
			}
			// Small samples cannot reach 7.8 reliably. A minimum of 7.3
			// still rejects textual resources while covering 1–2 KiB blobs.
			if minEntropy >= 7.3 {
				groups[group] = append(groups[group], opaqueClusterFile{name, info.Size(), minEntropy, sampled})
			}
			return nil
		})
	}
	var support []finding.Finding
	for _, item := range items {
		if item.RuleID == phantomComponentRule || item.RuleID == "resources.social_engineering_lure" || item.RuleID == "manifestaudit.dex_dynamic_code_load" {
			support = append(support, item)
		}
	}
	var keys []string
	for key, files := range groups {
		if len(files) >= 3 {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var out []finding.Finding
	for _, key := range keys {
		files := groups[key]
		sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
		kind, severity := finding.KindInventory, "info"
		if len(support) > 0 {
			kind, severity = finding.KindMalware, "high"
		}
		desc := fmt.Sprintf("%d generated-looking files in %s have high entropy across bounded beginning/middle/end samples and no recognized file header. They may hold encrypted or packed data; inspect these locations for a possible second stage.", len(files), key)
		item := finding.FromLegacy(finding.LegacyInput{
			RuleID: "resources.opaque_payload_cluster", Detector: "opaque_resource_cluster", Kind: kind,
			Category: string(types.CategoryAntiAnalysis), Title: "Cluster of opaque payload candidates",
			Description: desc, Severity: severity, Confidence: 0.85, Location: finding.Location{File: files[0].path},
			EvidenceType: "opaque_cluster", Evidence: desc,
		})
		for i, f := range files {
			if i >= 32 {
				break
			}
			item.Evidence = append(item.Evidence, finding.NewEvidence("opaque_file_sample", "High-entropy candidate", fmt.Sprintf("%s: size=%d bytes, sampled=%d, minimum sample entropy=%.3f bits/byte", f.path, f.size, f.sampled, f.entropy), finding.Location{File: f.path}))
		}
		for _, supporting := range support {
			item.SupportingFindings = append(item.SupportingFindings, supporting.ID)
			location := finding.Location{File: "AndroidManifest.xml"}
			if len(supporting.Locations) > 0 {
				location = supporting.Locations[0]
			}
			item.Evidence = append(item.Evidence, finding.NewEvidence("corroborating_finding", supporting.RuleID, supporting.Description, location))
		}
		item.Explanation = &finding.Explanation{Status: "observation", Summary: desc,
			Limitations: []string{"Entropy does not distinguish encryption from compressed or arbitrary data and does not prove executable content, loading, or malware family. Samples do not cover every byte."}}
		if len(support) > 0 {
			item.Explanation.Status = "heuristic"
			item.Description += " Independent manifest, loader or permission-lure evidence corroborates review priority."
		}
		out = append(out, item)
	}
	return out
}

func opaqueClusterGroup(name string) string {
	parts := strings.Split(name, "/")
	ext := strings.ToLower(path.Ext(name))
	stem := strings.TrimSuffix(path.Base(name), path.Ext(name))
	if len(parts) == 3 && parts[0] == "assets" && generatedAssetToken(parts[1], 6, 16) && generatedAssetToken(stem, 8, 16) {
		switch ext {
		case ".bin", ".db", ".cache", ".dat":
			return "assets/" + parts[1] + "/"
		}
	}
	if len(parts) == 2 && parts[0] == "res" && ext == ".bin" && len(stem) >= 1 && len(stem) <= 4 {
		for _, c := range stem {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return ""
			}
		}
		return "res/*.bin"
	}
	return ""
}

func generatedAssetToken(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	seen := map[byte]bool{}
	vowels := 0
	for i := range s {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
		seen[s[i]] = true
		if strings.ContainsRune("aeiou", rune(s[i])) {
			vowels++
		}
	}
	return len(seen) >= 4 && vowels <= len(s)/3
}

func recognizedOpaqueFormat(data []byte) bool {
	for _, magic := range [][]byte{
		[]byte("PK\x03\x04"), []byte("\x1f\x8b"), []byte("\x89PNG"), []byte("\xff\xd8\xff"), []byte("RIFF"), []byte("OggS"), []byte("SQLite format 3"),
		[]byte("\x7fELF"), []byte("dex\n"), []byte("wOFF"), []byte("wOF2"), []byte("\x28\xb5\x2f\xfd"), []byte("\xfd7zXZ"), []byte("7z\xbc\xaf\x27\x1c"),
	} {
		if bytes.HasPrefix(data, magic) {
			return true
		}
	}
	return false
}

func opaqueByteEntropy(data []byte) float64 {
	var counts [256]int
	for _, c := range data {
		counts[c]++
	}
	h := 0.0
	for _, n := range counts {
		if n > 0 {
			p := float64(n) / float64(len(data))
			h -= p * math.Log2(p)
		}
	}
	return h
}
