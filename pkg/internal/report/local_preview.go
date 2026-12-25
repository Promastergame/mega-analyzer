package report

import (
	"mega-analyzer/pkg/internal/bloodfilter"
	"mega-analyzer/pkg/internal/decisionai"
	"mega-analyzer/pkg/internal/imagesensitive"
	"mega-analyzer/pkg/media"
)

// Thumbnail checks are local, advisory and independent of the optional server.
func assessLocalThumbnail(extra *media.MediaMetadata, hint string) *decisionai.ImagePreview {
	if extra == nil || len(extra.Thumbnail) == 0 {
		return nil
	}
	local := bloodfilter.AssessBytes(extra.Thumbnail)
	out := &decisionai.ImagePreview{PolicyVersion: local.PolicyVersion, Status: local.Status, Blur: local.Blur, Classes: local.Classes, Score: local.Score, Source: local.Source, Reason: local.Reason, Calibrated: local.Calibrated}
	for _, r := range local.Regions {
		out.Regions = append(out.Regions, decisionai.PreviewRegion{Class: r.Class, X: r.X, Y: r.Y, W: r.W, H: r.H})
	}
	_, skin := imagesensitive.ScoreBytes(extra.Thumbnail, hint)
	if skin != "" {
		out.Blur = true
	}
	return out
}
