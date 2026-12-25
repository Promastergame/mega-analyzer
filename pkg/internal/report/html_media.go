package report

import (
	"encoding/base64"
	"fmt"
	"html"
	"path"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/decisionai"
	"mega-analyzer/pkg/internal/types"
	"mega-analyzer/pkg/media"
)

// iconForMediaFormat maps a media.MediaType string (jpeg, png, mp4, wav, pdf, apk, ...)
// to the closest available sprite icon.
func iconForMediaFormat(format string) string {
	switch strings.ToLower(format) {
	case "jpeg", "png", "gif", "webp", "bmp":
		return icon("image")
	case "mp4", "webm", "avi", "mov":
		return icon("video")
	case "wav", "mp3", "ogg", "flac":
		return icon("audio")
	case "pdf":
		return icon("file-text")
	case "dex":
		return icon("file-code")
	case "zip", "apk":
		return icon("package")
	default:
		return icon("file")
	}
}

// iconForRegionType picks a representative icon for a detected embedded-region
// signal name (e.g. "privacy_leak", "high_entropy", "suspicious_payload").
func iconForRegionType(typ string) string {
	t := strings.ToLower(typ)
	switch {
	case strings.Contains(t, "gps") || strings.Contains(t, "location"):
		return icon("map-pin")
	case strings.Contains(t, "privacy"):
		return icon("shield")
	case strings.Contains(t, "url") || strings.Contains(t, "link"):
		return icon("link")
	case strings.Contains(t, "entropy"):
		return icon("chart-bar")
	case strings.Contains(t, "payload") || strings.Contains(t, "exploit"):
		return icon("alert-triangle")
	case strings.Contains(t, "apk") || strings.Contains(t, "dex") || strings.Contains(t, "zip"):
		return icon("package")
	default:
		return icon("alert-circle")
	}
}

// iconForRecoveredKey picks a representative icon for a recovered-metadata key
// (e.g. "gps_latitude", "device_model", "url").
func iconForRecoveredKey(key string) string {
	k := strings.ToLower(key)
	switch {
	case strings.Contains(k, "gps") || strings.Contains(k, "lat") || strings.Contains(k, "lon"):
		return icon("map-pin")
	case strings.Contains(k, "url") || strings.Contains(k, "link"):
		return icon("link")
	case strings.Contains(k, "time") || strings.Contains(k, "date"):
		return icon("clock")
	case strings.Contains(k, "camera") || strings.Contains(k, "lens") || strings.Contains(k, "settings"):
		return icon("camera")
	case strings.Contains(k, "screenshot"):
		return icon("device-mobile")
	case strings.Contains(k, "dimension"):
		return icon("image")
	default:
		return icon("info-circle")
	}
}

// buildMediaForensicsSection generates the HTML for Media/Polyglot anomalies.
func (r *HTMLReporter) buildMediaForensicsSection(sb htmlWriter, view HTMLReportView) {
	if len(view.Report.MediaReports) == 0 {
		return
	}

	sb.WriteString(`<section class="section" id="media-forensics">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Media analysis")+`</span></h2>`, icon("camera")))
	sb.WriteString(`<p class="section-desc">` + r.ui("Container structure, format mismatches and embedded data. The file score measures structural anomalies.") + `</p>`)

	sb.WriteString(`<div class="media-container">`)
	sb.WriteString(`<style>#media-forensics .media-img-placeholder{color:var(--text-secondary);font-size:12px}#media-forensics .media-preview-toggle{cursor:pointer;padding:6px 12px;border:1px solid var(--border-default);border-radius:6px;background:var(--bg-secondary);color:var(--text-primary)}</style>`)

	reports := make(map[string]MediaReportView, len(view.Report.MediaReports))
	for _, md := range view.Report.MediaReports {
		reports[md.Path] = md
	}
	grouped := make(map[string]bool)
	for index, assembly := range recoveredMediaAssemblies(view.Report.CodeRecovery) {
		r.buildMediaAssembly(sb, index, assembly, reports)
		for _, file := range assembly.sources {
			grouped[file] = true
		}
	}
	for _, md := range view.Report.MediaReports {
		if !grouped[md.Path] {
			r.buildMediaCard(sb, md)
		}
	}
	sb.WriteString(`</div><script>` + mediaJS + `</script></section>`)
}

type mediaAssembly struct {
	sources   []string
	kind      string
	fragments []types.RecoveredFragment
}

func recoveredMediaAssemblies(recovery *types.CodeRecoverySummary) []mediaAssembly {
	if recovery == nil {
		return nil
	}
	var assemblies []mediaAssembly
	for _, a := range recovery.Artifacts {
		if a.Status != "verified" || a.SourceProofKind != "static_code_reconstruction" || a.Depth != 1 {
			continue
		}
		var sources []string
		for _, fragment := range a.Fragments {
			sources = append(sources, fragment.Path)
		}
		if len(sources) == 0 {
			sources = types.RecoveredAssetSourcePaths(a.Metadata["source_path"])
		}
		if len(sources) >= 2 {
			assemblies = append(assemblies, mediaAssembly{sources: sources, kind: strings.ToUpper(a.Kind), fragments: a.Fragments})
		}
	}
	return assemblies
}

func (r *HTMLReporter) buildMediaAssembly(sb htmlWriter, index int, assembly mediaAssembly, reports map[string]MediaReportView) {
	lang := r.mdOpts.Language
	selected := 0
	for i, file := range assembly.sources {
		md, best := reports[file], reports[assembly.sources[selected]]
		if md.RiskScore > best.RiskScore || (md.HasMediaData && !best.HasMediaData) {
			selected = i
		}
	}
	sb.WriteString(`<div class="media-assembly" data-media-assembly>`)
	fmt.Fprintf(sb, `<div class="media-assembly-header"><h3>%s</h3><a href="#code-recovery">%s</a></div><div class="media-fragments" role="group" aria-label="%s">`,
		fmt.Sprintf(lang.pick("Source files for the recovered %s (%d)", "Файлы в составе восстановленного %s (%d)"), html.EscapeString(assembly.kind), len(assembly.sources)),
		r.ui("Recovered code"), lang.pick("Select a fragment", "Выберите фрагмент"))
	for i, file := range assembly.sources {
		id := fmt.Sprintf("media-%d-fragment-%d", index, i)
		fmt.Fprintf(sb, `<input type="radio" name="media-assembly-%d" id="%s-select" aria-controls="%s"%s><label for="%s-select" title="%s">%s</label>`,
			index, id, id, ifStr(i == selected, " checked", ""), id, html.EscapeString(file), html.EscapeString(path.Base(file)))
		fmt.Fprintf(sb, `<div id="%s" data-media-fragment><p class="media-fragment-position">%s</p>`, id,
			fmt.Sprintf(lang.pick("Fragment %d of %d in reconstruction order", "Фрагмент %d из %d в порядке сборки"), i+1, len(assembly.sources)))
		if i < len(assembly.fragments) {
			fragment := assembly.fragments[i]
			fmt.Fprintf(sb, `<dl class="region-facts"><div><dt>%s</dt><dd><code>0x%x</code></dd></div><div><dt>%s</dt><dd>%d</dd></div><div><dt>%s</dt><dd><code>%s</code></dd></div>`,
				lang.pick("Offset in joined data", "Смещение в сборке"), fragment.Offset, r.ui("Bytes"), fragment.Size,
				lang.pick("First bytes (hex)", "Первые байты (hex)"), html.EscapeString(fragment.PrefixHex))
			fmt.Fprintf(sb, `<div><dt>%s</dt><dd>%.2f</dd></div>`, lang.pick("Entropy (bits per byte)", "Энтропия (бит/байт)"), fragment.Entropy)
			sb.WriteString(`</dl>`)
		}
		md, ok := reports[file]
		if !ok {
			md = MediaReportView{Path: file, SeverityClass: "info"}
		}
		r.buildMediaCard(sb, md)
		sb.WriteString(`</div>`)
	}
	sb.WriteString(`</div></div>`)
}

func (r *HTMLReporter) buildMediaCard(sb htmlWriter, md MediaReportView) {
	sb.WriteString(fmt.Sprintf(`<div class="media-card border-%s">`, md.SeverityClass))

	lang := r.mdOpts.Language
	fmt.Fprintf(sb, `<header class="media-header"><div class="media-file"><span class="media-file-icon">%s</span><div><h3>%s</h3><code>%s</code>`,
		iconForMediaFormat(strings.TrimPrefix(path.Ext(md.Path), ".")), html.EscapeString(path.Base(md.Path)), html.EscapeString(md.Path))
	if md.Size > 0 {
		fmt.Fprintf(sb, `<span class="media-file-size">%s</span>`, humanSize(md.Size))
	}
	sb.WriteString(`</div></div>`)
	if md.HasMediaData {
		fmt.Fprintf(sb, `<div class="media-index"><span>%s</span><strong>%d<small> / 100</small></strong></div>`, lang.pick("Structural anomaly", "Отклонение структуры"), md.RiskScore)
	}
	sb.WriteString(`</header>`)
	if !md.HasMediaData {
		fmt.Fprintf(sb, `<p class="media-no-details">%s</p>`, lang.pick("The report records this fragment as part of the reconstruction. Individual media analysis details are unavailable.", "Фрагмент входит в сборку. Отдельных результатов анализа для этого файла в отчёте нет."))
	}

	// Polyglot Info
	if md.IsPolyglot {
		sb.WriteString(`<div class="media-polyglot">`)
		sb.WriteString(fmt.Sprintf(`<span class="polyglot-primary">`+r.ui("%s Primary format · %s")+`</span>`, iconForMediaFormat(md.PrimaryFormat), html.EscapeString(strings.ToUpper(md.PrimaryFormat))))
		if len(md.HiddenFormats) > 0 {
			sb.WriteString(`<span class="polyglot-hidden-label">` + r.ui("Embedded formats") + `</span>`)
			for _, hf := range md.HiddenFormats {
				sb.WriteString(fmt.Sprintf(`<span class="polyglot-hidden">%s %s</span>`, iconForMediaFormat(hf), html.EscapeString(strings.ToUpper(hf))))
			}
		}
		sb.WriteString(`</div>`)
	}

	if len(md.Regions) > 0 {
		sb.WriteString(`<ul class="media-region-list">`)
		for _, reg := range md.Regions {
			key, _, _ := strings.Cut(reg.Type, ":")
			title := reg.Type
			switch key {
			case string(media.SignalZIPEOCD):
				title = lang.pick("ZIP end-of-directory record", "Концевая запись каталога ZIP")
			case "high_entropy":
				title = lang.pick("High byte entropy", "Высокая энтропия данных")
			}
			fmt.Fprintf(sb, `<li><h4>%s %s</h4><dl class="region-facts"><div><dt>%s</dt><dd>%s</dd></div><div><dt>%s</dt><dd>%s</dd></div><div><dt>%s</dt><dd>%.2f</dd></div></dl>`,
				iconForRegionType(key), html.EscapeString(title), r.ui("Offset"), html.EscapeString(reg.Offset), r.ui("Size"), humanSize(int64(reg.Size)), lang.pick("Signal strength", "Сила признака"), reg.Severity)
			if reg.Reason != "" || title != reg.Type {
				fmt.Fprintf(sb, `<details class="region-detail"><summary>%s</summary><code>%s</code><p>%s</p></details>`, lang.pick("Detector evidence", "Данные детектора"), html.EscapeString(reg.Type), html.EscapeString(reg.Reason))
			}
			sb.WriteString("</li>")
		}
		sb.WriteString("</ul>")
	}

	// Recovered Data
	if len(md.RecoveredData) > 0 {
		sb.WriteString(`<div class="media-recovered">`)
		sb.WriteString(fmt.Sprintf(`<div class="recovered-title">`+r.ui("%s Extracted metadata")+`</div>`, icon("database")))
		sb.WriteString(`<ul class="recovered-list">`)
		keys := make([]string, 0, len(md.RecoveredData))
		for key := range md.RecoveredData {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			sb.WriteString(fmt.Sprintf(`<li>%s<strong>%s:</strong> <span class="mono">%s</span></li>`,
				iconForRecoveredKey(key), html.EscapeString(key), html.EscapeString(md.RecoveredData[key])))
		}
		sb.WriteString(`</ul>`)
		sb.WriteString(`</div>`)
	}

	// Extended forensic detail (full EXIF dump, XMP, PNG chunk table,
	// ICC profile, embedded thumbnail, trailing/overlay data) - present
	// even for files that scored 0 risk, since a full metadata picture
	// (e.g. "which camera took this") is useful on its own.
	if md.Extra != nil {
		r.writeMediaThumbnailWithPreview(sb, md.Extra, md.ThumbnailPreview, md.NoImageBlur)
		r.writeMediaTrailingData(sb, md.Extra)
		r.writeMediaICCProfile(sb, md.Extra)
		r.writeMediaXMP(sb, md.Extra)
		r.writeMediaAllTags(sb, md.Extra)
		r.writeMediaPNGChunks(sb, md.Extra)
	}

	sb.WriteString(`</div>`) // end media-card
}

// writeMediaThumbnail renders the embedded EXIF thumbnail (IFD1), if any, as
// an inline base64 data URI - encoded here at render time, never stored
// pre-encoded, so the size cap on the raw bytes (see media.maxThumbnailBytes)
// is what actually bounds memory/report size.
func (r *HTMLReporter) writeMediaThumbnail(sb htmlWriter, extra *media.MediaMetadata) {
	r.writeMediaThumbnailWithPreview(sb, extra, nil, false)
}

func (r *HTMLReporter) writeMediaThumbnailWithPreview(sb htmlWriter, extra *media.MediaMetadata, preview *decisionai.ImagePreview, noBlur bool) {
	if len(extra.Thumbnail) == 0 {
		return
	}
	mime := extra.ThumbnailMime
	if mime != "image/jpeg" && mime != "image/png" && mime != "image/gif" {
		mime = "image/jpeg"
	}
	dataURI := "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(extra.Thumbnail)
	hidePreview := preview != nil && !noBlur && (preview.Blur || preview.Status != "checked")
	if hidePreview {
		sb.WriteString(`<div class="media-thumb is-sensitive-hidden">`)
	} else {
		sb.WriteString(`<div class="media-thumb">`)
	}
	if hidePreview {
		// No src until revealed, so the thumbnail is not rendered (not
		// merely blurred) while hidden; the toggle moves data-src to src.
		sb.WriteString(`<span class="media-img-placeholder" role="img" aria-label="` + r.ui("Thumbnail hidden") + `">` + r.ui("Thumbnail hidden") + `</span>`)
		sb.WriteString(fmt.Sprintf(`<img data-src="%s" alt="Embedded EXIF thumbnail" loading="lazy" hidden />`, dataURI))
	} else {
		sb.WriteString(fmt.Sprintf(`<img src="%s" alt="Embedded EXIF thumbnail" loading="lazy" />`, dataURI))
	}
	sb.WriteString(fmt.Sprintf(`<span class="media-thumb-caption">`+r.ui("%s Embedded thumbnail (%s)")+`</span>`, icon("image"), humanSize(int64(extra.ThumbnailSizeBytes))))
	if hidePreview {
		sb.WriteString(`<button type="button" class="media-preview-toggle" data-thumbnail-toggle data-show="` + r.ui("Show") + `" data-hide="` + r.ui("Hide") + `" data-hidden-label="` + r.ui("Thumbnail hidden") + `" aria-expanded="false">` + r.ui("Show") + `</button>`)
	}
	sb.WriteString(`</div>`)
}

// writeMediaTrailingData flags bytes found after the file's logical end
// (PNG IEND / JPEG EOI) - a classic overlay/polyglot/steganography signal,
// surfaced whether or not it was already reflected in HiddenFormats.
func (r *HTMLReporter) writeMediaTrailingData(sb htmlWriter, extra *media.MediaMetadata) {
	td := extra.TrailingData
	if td == nil {
		return
	}
	sb.WriteString(`<div class="media-trailing">`)
	if td.DetectedFormat != "" {
		sb.WriteString(fmt.Sprintf(`%s <strong>`+r.ui("Trailing data")+`</strong> `+r.ui("%s after the end of the file (offset 0x%x), format")+` <span class="mono">%s</span>`,
			icon("alert-triangle"), humanSize(int64(td.Size)), td.Offset, html.EscapeString(td.DetectedFormat)))
	} else {
		sb.WriteString(fmt.Sprintf(`%s <strong>`+r.ui("Trailing data")+`</strong> `+r.ui("%s after the end of the file (offset 0x%x), unknown format"),
			icon("alert-circle"), humanSize(int64(td.Size)), td.Offset))
	}
	sb.WriteString(`</div>`)
}

// writeMediaICCProfile renders a one-line summary of an embedded ICC color
// profile (PNG iCCP), when its header was parsed successfully.
func (r *HTMLReporter) writeMediaICCProfile(sb htmlWriter, extra *media.MediaMetadata) {
	icc := extra.ICCProfile
	if icc == nil {
		return
	}
	sb.WriteString(`<div class="media-icc">`)
	sb.WriteString(fmt.Sprintf(`%s <strong>`+r.ui("ICC profile")+`</strong> %s`, icon("adjustments"), html.EscapeString(icc.ProfileDescription)))
	if icc.ColorSpace != "" {
		sb.WriteString(fmt.Sprintf(` <span class="mono">%s</span>`, html.EscapeString(icc.ColorSpace)))
	}
	if icc.DeviceClass != "" {
		sb.WriteString(fmt.Sprintf(` (%s)`, html.EscapeString(icc.DeviceClass)))
	}
	sb.WriteString(fmt.Sprintf(` - %s`, humanSize(int64(icc.ProfileSize))))
	sb.WriteString(`</div>`)
}

// writeMediaXMP renders parsed XMP (Dublin-Core/Exif/tiff/photoshop) fields
// as a key/value list, collapsible alongside the raw packet for full review.
func (r *HTMLReporter) writeMediaXMP(sb htmlWriter, extra *media.MediaMetadata) {
	if len(extra.XMP) == 0 {
		return
	}
	sb.WriteString(`<details class="media-xmp">`)
	sb.WriteString(fmt.Sprintf(`<summary>`+r.ui("%s XMP metadata (fields: %d)")+`</summary>`, icon("tag"), len(extra.XMP)))
	sb.WriteString(`<ul class="recovered-list">`)
	keys := make([]string, 0, len(extra.XMP))
	for k := range extra.XMP {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sb.WriteString(fmt.Sprintf(`<li>%s<strong>%s:</strong> <span class="mono">%s</span></li>`,
			icon("info-circle"), html.EscapeString(k), html.EscapeString(extra.XMP[k])))
	}
	sb.WriteString(`</ul>`)
	if extra.XMPRaw != "" {
		sb.WriteString(`<details class="media-xmp-raw"><summary>` + r.ui("Raw XMP data") + `</summary>`)
		sb.WriteString(fmt.Sprintf(`<pre class="mono">%s</pre>`, html.EscapeString(extra.XMPRaw)))
		sb.WriteString(`</details>`)
	}
	sb.WriteString(`</details>`)
}

// writeMediaAllTags renders the complete generic EXIF tag dump (every tag
// the file carries across IFD0/ExifSubIFD/GPS, recognized or not) in a
// collapsible table - the forensic "show me everything" view that a curated
// field list can never fully replace (MakerNote, InteropIFD, etc.).
func (r *HTMLReporter) writeMediaAllTags(sb htmlWriter, extra *media.MediaMetadata) {
	if len(extra.AllTags) == 0 {
		return
	}
	sb.WriteString(`<details class="media-alltags">`)
	sb.WriteString(fmt.Sprintf(`<summary>`+r.ui("%s EXIF tags (%d)")+`</summary>`, icon("list-details"), len(extra.AllTags)))
	sb.WriteString(`<table class="mc-hardening"><thead><tr><th>IFD</th><th>` + r.ui("Tag") + `</th><th>` + r.ui("Name") + `</th><th>` + r.ui("Type") + `</th><th>` + r.ui("Value") + `</th></tr></thead><tbody>`)
	for _, tg := range extra.AllTags {
		name := tg.Name
		if name == "" {
			name = `<span class="text-muted">unknown</span>`
		} else {
			name = html.EscapeString(name)
		}
		sb.WriteString(fmt.Sprintf(`<tr><td>%s</td><td class="mono">%s</td><td>%s</td><td class="mono">%s</td><td class="mono">%s</td></tr>`,
			html.EscapeString(tg.IFD.String()), html.EscapeString(tg.Tag.String()), name, html.EscapeString(tg.Type.String()), html.EscapeString(tg.Value)))
	}
	sb.WriteString(`</tbody></table></details>`)
}

// writeMediaPNGChunks renders the full ordered PNG chunk table - offset,
// type, size, CRC validity - "очень полезно для форензики": a hand-crafted
// or steganography-laden PNG often shows up here as unexpected chunk types,
// suspicious sizes, or a chunk with an invalid CRC.
func (r *HTMLReporter) writeMediaPNGChunks(sb htmlWriter, extra *media.MediaMetadata) {
	if len(extra.PNGChunks) == 0 {
		return
	}
	sb.WriteString(`<details class="media-pngchunks">`)
	sb.WriteString(fmt.Sprintf(`<summary>`+r.ui("%s PNG chunks (%d)")+`</summary>`, icon("box"), len(extra.PNGChunks)))
	sb.WriteString(`<table class="mc-hardening"><thead><tr><th>` + r.ui("Offset") + `</th><th>` + r.ui("Type") + `</th><th>` + r.ui("Size") + `</th><th>CRC</th></tr></thead><tbody>`)
	for _, c := range extra.PNGChunks {
		crcIcon := icon("check-circle-feedback")
		crcClass := "text-low"
		if !c.CRCValid {
			crcIcon = icon("x-circle-feedback")
			crcClass = "text-critical"
		}
		sb.WriteString(fmt.Sprintf(`<tr><td class="mono">0x%x</td><td class="mono">%s</td><td>%s</td><td><span class="%s">%s</span></td></tr>`,
			c.Offset, html.EscapeString(c.Type), humanSize(int64(c.Size)), crcClass, crcIcon))
	}
	sb.WriteString(`</tbody></table></details>`)
}
