package apkloader

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mega-analyzer/pkg/internal/apkzip"
	"mega-analyzer/pkg/internal/types"
	"path"
	"sort"
	"strings"
)

// Hash candidate lure images directly from the archive. This is metadata,
// independent from the optional media extraction/viewer and never renders files.
func InspectLureAssetHashes(apk string) []types.AssetDigest {
	z, err := apkzip.OpenReader(apk)
	if err != nil {
		return nil
	}
	defer z.Close()
	out := []types.AssetDigest{}
	budget := int64(32 << 20)
	for _, f := range z.File {
		name := strings.TrimPrefix(strings.ReplaceAll(f.Name, "\\", "/"), "/")
		ext := strings.ToLower(path.Ext(name))
		if !strings.HasPrefix(name, "assets/") || f.UncompressedSize64 > 8<<20 || f.UncompressedSize64 == 0 {
			continue
		}
		if ext != ".png" && ext != ".jpg" && ext != ".jpeg" && ext != ".webp" && ext != ".svg" {
			continue
		}
		if int64(f.UncompressedSize64) > budget {
			continue
		}
		budget -= int64(f.UncompressedSize64)
		r, err := f.Open()
		if err != nil {
			continue
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(r, int64(f.UncompressedSize64)+1))
		r.Close()
		if err != nil || uint64(n) != f.UncompressedSize64 {
			continue
		}
		out = append(out, types.AssetDigest{Path: name, SHA256: hex.EncodeToString(h.Sum(nil)), Size: uint64(n)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
