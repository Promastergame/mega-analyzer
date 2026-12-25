package imageforensics

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"io"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	gifcodec "image/gif"
	jpegcodec "image/jpeg"
	pngcodec "image/png"
)

// ═══════════════════════════════════════════════════════════════════════════════
// STEGANALYSIS — hidden-text search in images ("outguess-style")
//
// OutGuess and friends hide a message without changing how a picture
// looks: in the least-significant bits (LSB) of pixels or of JPEG DCT
// coefficients, or smuggled into metadata and spare segments. This file
// hunts for readable text in the places such tools actually write:
//
//   - LSB planes of decoded pixels (PNG / JPEG / GIF) and of the raw
//     BMP pixel array — packed MSB-first and LSB-first, combined RGB,
//     BGR and per-channel, scanned for printable ASCII / UTF-8 runs.
//   - PNG text chunks (tEXt / zTXt / iTXt, zlib payloads inflated
//     under a hard bound).
//   - JPEG COM and APPn segment payloads (JFIF/Exif headers skipped —
//     EXIF fields are already surfaced by the EXIF parser).
//   - GIF comment extensions and WebP EXIF/XMP/ICC chunks.
//
// It also runs the classic pairs-of-values chi-square test
// (Westfeld & Pfitzmann): sequential LSB replacement equalises the
// frequencies of value pairs (2i, 2i+1), which shows up as an
// implausibly good chi-square fit. That is a *signal*, never proof.
//
// Honest scope note: genuine OutGuess payloads are scattered through
// the DCT coefficients along a password-seeded pseudo-random path and
// cannot be read back without the password. We do not pretend to
// crack them. What we recover is everything reachable without a key:
// sequential LSB text, metadata text, and the statistical footprint
// that password-scattered embedding still leaves behind.
//
// Everything here is bounded (pixel/sample/string caps) and
// panic-safe: malformed containers degrade to "no findings".
// ═══════════════════════════════════════════════════════════════════════

// StegoFinding is one recovered piece of hidden text.
type StegoFinding struct {
	Method  string `json:"method"` // e.g. "lsb:pixels-rgb-msb", "png:tEXt"
	Excerpt string `json:"excerpt"`
	Length  int    `json:"length"`
}

// StegoReport summarises the hidden-text hunt for one image.
type StegoReport struct {
	Findings      []StegoFinding `json:"findings,omitempty"`
	Signals       []string       `json:"signals,omitempty"`
	ChiSquare     float64        `json:"chi_square,omitempty"`
	ChiSquareP    float64        `json:"chi_square_p_value,omitempty"`
	LSBChecked    bool           `json:"lsb_checked,omitempty"`
	PixelScanNote string         `json:"pixel_scan_note,omitempty"`
}

// HasHiddenText reports whether any readable hidden text was recovered.
func (r StegoReport) HasHiddenText() bool { return len(r.Findings) > 0 }

const (
	// maxStegoPixels bounds decoded-pixel LSB work (memory + CPU).
	maxStegoPixels = 16_000_000
	// maxStegoFindings bounds report size.
	maxStegoFindings = 8
	// maxStegoExcerptRunes bounds a single excerpt (rune-safe).
	maxStegoExcerptRunes = 200
	// maxInflatedText bounds zlib inflation of PNG text chunks.
	maxInflatedText = 256 << 10
)

// AnalyzeStego runs the hidden-text hunt over one image blob. mime is
// the sniffed type from SniffMime ("image/png", "image/jpeg", ...).
func AnalyzeStego(data []byte, mime string) (rep StegoReport) {
	defer func() { notePanic("imageforensics.stego", recover()) }()

	switch mime {
	case "image/png":
		for _, f := range pngTextFindings(data) {
			addStegoFinding(&rep, f)
		}
	case "image/jpeg":
		for _, f := range jpegSegmentTextFindings(data) {
			addStegoFinding(&rep, f)
		}
	case "image/gif":
		for _, f := range gifCommentFindings(data) {
			addStegoFinding(&rep, f)
		}
	case "image/webp":
		for _, f := range webpChunkTextFindings(data) {
			addStegoFinding(&rep, f)
		}
	case "image/bmp":
		bmpPixelLSBFindings(data, &rep)
	}

	// Decoded-pixel LSB planes (PNG/JPEG/GIF via the stdlib decoders).
	switch mime {
	case "image/png", "image/jpeg", "image/gif":
		decodedPixelLSBFindings(data, mime, &rep)
	}
	return rep
}

func addStegoFinding(rep *StegoReport, f StegoFinding) {
	if len(rep.Findings) >= maxStegoFindings {
		return
	}
	f.Excerpt = cleanWhitespace(f.Excerpt)
	if f.Excerpt == "" {
		return
	}
	f.Excerpt = truncateRunes(f.Excerpt, maxStegoExcerptRunes)
	if f.Length == 0 {
		f.Length = utf8.RuneCountInString(f.Excerpt)
	}
	for _, e := range rep.Findings {
		if e.Method == f.Method && e.Excerpt == f.Excerpt {
			return
		}
	}
	rep.Findings = append(rep.Findings, f)
}

// ─── metadata text ───────────────────────────────────────────────────────────

func pngTextFindings(data []byte) []StegoFinding {
	var out []StegoFinding
	if len(data) < len(pngMagic)+8 || !bytes.Equal(data[:len(pngMagic)], pngMagic) {
		return nil
	}
	pos := len(pngMagic)
	for pos+8 <= len(data) {
		length := binary.BigEndian.Uint32(data[pos : pos+4])
		ctype := string(data[pos+4 : pos+8])
		dataStart := pos + 8
		dataEnd := dataStart + int(length)
		if dataEnd < dataStart || dataEnd+4 > len(data) {
			return out
		}
		payload := data[dataStart:dataEnd]
		switch ctype {
		case "tEXt":
			kw, val, ok := splitKeyword(payload)
			if ok && utf8.RuneCountInString(val) >= 8 {
				out = append(out, StegoFinding{Method: "png:tEXt", Excerpt: kw + ": " + val})
			}
		case "zTXt":
			kw, rest, ok := splitKeywordBytes(payload)
			if !ok || len(rest) < 1 {
				break
			}
			if plain, ok := inflateBounded(rest[1:]); ok {
				val := cleanTextBytes(plain)
				if utf8.RuneCountInString(val) >= 8 {
					out = append(out, StegoFinding{Method: "png:zTXt", Excerpt: kw + ": " + val})
				}
			}
		case "iTXt":
			if f, ok := parseITXt(payload); ok {
				out = append(out, f)
			}
		}
		if ctype == "IEND" {
			return out
		}
		pos = dataEnd + 4
	}
	return out
}

func parseITXt(payload []byte) (StegoFinding, bool) {
	kw, rest, ok := splitKeywordBytes(payload)
	if !ok || len(rest) < 2 {
		return StegoFinding{}, false
	}
	compressed := rest[0] == 1
	rest = rest[2:] // skip compression flag + method
	// language tag (null-terminated), translated keyword (null-terminated)
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return StegoFinding{}, false
	}
	rest = rest[i+1:]
	i = bytes.IndexByte(rest, 0)
	if i < 0 {
		return StegoFinding{}, false
	}
	text := rest[i+1:]
	if compressed {
		plain, ok := inflateBounded(text)
		if !ok {
			return StegoFinding{}, false
		}
		text = plain
	}
	val := cleanTextBytes(text)
	if utf8.RuneCountInString(val) < 8 {
		return StegoFinding{}, false
	}
	return StegoFinding{Method: "png:iTXt", Excerpt: kw + ": " + val}, true
}

func splitKeyword(payload []byte) (string, string, bool) {
	kw, rest, ok := splitKeywordBytes(payload)
	if !ok {
		return "", "", false
	}
	return kw, cleanTextBytes(rest), true
}

func splitKeywordBytes(payload []byte) (string, []byte, bool) {
	i := bytes.IndexByte(payload, 0)
	if i < 0 {
		return "", nil, false
	}
	return cleanTextBytes(payload[:i]), payload[i+1:], true
}

func inflateBounded(data []byte) ([]byte, bool) {
	zr, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, maxInflatedText+1))
	if err != nil || len(out) > maxInflatedText {
		return nil, false
	}
	return out, true
}

func jpegSegmentTextFindings(data []byte) []StegoFinding {
	var out []StegoFinding
	if len(data) < 4 || data[0] != 0xFF || data[1] != 0xD8 {
		return nil
	}
	pos := 2
	for pos+1 < len(data) {
		if data[pos] != 0xFF {
			return out
		}
		marker := data[pos+1]
		for marker == 0xFF && pos+2 < len(data) {
			pos++
			marker = data[pos+1]
		}
		switch {
		case marker == 0xD8 || (marker >= 0xD0 && marker <= 0xD7):
			pos += 2
			continue
		case marker == 0xD9 || marker == 0xDA: // EOI / SOS: segments are over
			return out
		}
		if pos+4 > len(data) {
			return out
		}
		length := int(data[pos+2])<<8 | int(data[pos+3])
		if length < 2 {
			return out
		}
		payloadStart := pos + 4
		payloadEnd := pos + 2 + length
		if payloadEnd > len(data) || payloadEnd < payloadStart {
			return out
		}
		payload := data[payloadStart:payloadEnd]

		switch {
		case marker == 0xFE: // COM
			if val := cleanTextBytes(payload); utf8.RuneCountInString(val) >= 8 {
				out = append(out, StegoFinding{Method: "jpeg:com", Excerpt: val})
			}
		case marker >= 0xE0 && marker <= 0xEF: // APPn
			// JFIF header and EXIF blocks are structured metadata
			// (EXIF is surfaced by the EXIF parser); ICC profiles are
			// colour data. Everything else is fair game.
			if marker == 0xE0 || marker == 0xE2 {
				break
			}
			if marker == 0xE1 && bytes.HasPrefix(payload, []byte("Exif\x00\x00")) {
				break
			}
			method := fmt.Sprintf("jpeg:app%x", marker-0xE0)
			for _, s := range printableStrings(payload, 20) {
				if textLike(s) {
					out = append(out, StegoFinding{Method: method, Excerpt: s})
				}
			}
		}
		pos = payloadEnd
	}
	return out
}

func gifCommentFindings(data []byte) []StegoFinding {
	var out []StegoFinding
	text, ok := gifCommentText(data)
	if ok && utf8.RuneCountInString(text) >= 8 {
		out = append(out, StegoFinding{Method: "gif:comment", Excerpt: text})
	}
	return out
}

func gifCommentText(data []byte) (string, bool) {
	if len(data) < 13 {
		return "", false
	}
	if !bytes.Equal(data[:6], []byte("GIF87a")) && !bytes.Equal(data[:6], []byte("GIF89a")) {
		return "", false
	}
	pos := 13
	if data[10]&0x80 != 0 {
		pos += 3 * (1 << ((data[10] & 0x07) + 1))
	}
	var buf bytes.Buffer
	for pos < len(data) {
		switch data[pos] {
		case 0x3B: // trailer
			return cleanTextBytes(buf.Bytes()), buf.Len() > 0
		case 0x21: // extension
			if pos+2 >= len(data) {
				return "", false
			}
			label := data[pos+1]
			pos += 2
			// Collect sub-blocks; keep comments, skip the rest.
			for pos < len(data) {
				size := int(data[pos])
				pos++
				if size == 0 {
					break
				}
				if pos+size > len(data) {
					return "", false
				}
				if label == 0xFE && buf.Len() < 1<<20 {
					buf.Write(data[pos : pos+size])
				}
				pos += size
			}
		case 0x2C: // image descriptor + LZW data
			if pos+10 > len(data) {
				return "", false
			}
			imgPacked := data[pos+9]
			pos += 10
			if imgPacked&0x80 != 0 {
				pos += 3 * (1 << ((imgPacked & 0x07) + 1))
			}
			if pos >= len(data) {
				return "", false
			}
			pos++ // LZW minimum code size
			for pos < len(data) {
				size := int(data[pos])
				pos++
				if size == 0 {
					break
				}
				if pos+size > len(data) {
					return "", false
				}
				pos += size
			}
		default:
			return "", false
		}
	}
	return cleanTextBytes(buf.Bytes()), buf.Len() > 0
}

func webpChunkTextFindings(data []byte) []StegoFinding {
	var out []StegoFinding
	if len(data) < 12 || !bytes.Equal(data[:4], []byte("RIFF")) || !bytes.Equal(data[8:12], []byte("WEBP")) {
		return nil
	}
	pos := 12
	for pos+8 <= len(data) {
		fourcc := string(data[pos : pos+4])
		size := int(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		start := pos + 8
		end := start + size
		if size < 0 || end > len(data) {
			return out
		}
		var method string
		switch fourcc {
		case "EXIF":
			method = "webp:exif"
		case "XMP ":
			method = "webp:xmp"
		case "ICCP":
			method = "webp:iccp"
		}
		if method != "" {
			for _, s := range printableStrings(data[start:end], 20) {
				if textLike(s) {
					out = append(out, StegoFinding{Method: method, Excerpt: s})
				}
			}
		}
		pos = end + size%2 // chunks are word-aligned
	}
	return out
}

// ─── LSB planes ──────────────────────────────────────────────────────────────

func decodedPixelLSBFindings(data []byte, mime string, rep *StegoReport) {
	r := bytes.NewReader(data)
	var cfgW, cfgH int
	switch mime {
	case "image/png":
		cfg, err := pngcodec.DecodeConfig(r)
		if err != nil {
			return
		}
		cfgW, cfgH = cfg.Width, cfg.Height
	case "image/jpeg":
		cfg, err := jpegcodec.DecodeConfig(r)
		if err != nil {
			return
		}
		cfgW, cfgH = cfg.Width, cfg.Height
	case "image/gif":
		cfg, err := gifcodec.DecodeConfig(r)
		if err != nil {
			return
		}
		cfgW, cfgH = cfg.Width, cfg.Height
	}
	if cfgW <= 0 || cfgH <= 0 {
		return
	}
	if int64(cfgW)*int64(cfgH) > maxStegoPixels {
		rep.PixelScanNote = fmt.Sprintf("pixel LSB scan skipped: %dx%d exceeds %d pixel bound", cfgW, cfgH, maxStegoPixels)
		rep.Signals = append(rep.Signals, rep.PixelScanNote)
		return
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return
	}
	var img interface {
		At(x, y int) color.Color
		Bounds() image.Rectangle
	}
	switch mime {
	case "image/png":
		im, err := pngcodec.Decode(r)
		if err != nil {
			return
		}
		img = im
	case "image/jpeg":
		im, err := jpegcodec.Decode(r)
		if err != nil {
			return
		}
		img = im
	case "image/gif":
		im, err := gifcodec.Decode(r)
		if err != nil {
			return
		}
		img = im
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 || int64(w)*int64(h) > maxStegoPixels {
		return
	}
	rep.LSBChecked = true
	n := w * h
	rgb := make([]byte, 0, n*3)
	bgr := make([]byte, 0, n*3)
	chR := make([]byte, 0, n)
	chG := make([]byte, 0, n)
	chB := make([]byte, 0, n)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			c := color.RGBAModel.Convert(img.At(x, y)).(color.RGBA)
			rgb = append(rgb, c.R, c.G, c.B)
			bgr = append(bgr, c.B, c.G, c.R)
			chR = append(chR, c.R)
			chG = append(chG, c.G)
			chB = append(chB, c.B)
		}
	}
	addChiSquareSignal(rgb, rep)
	searchLSBSeq(rgb, "lsb:pixels-rgb", rep)
	searchLSBSeq(bgr, "lsb:pixels-bgr", rep)
	searchLSBSeq(chR, "lsb:pixels-r", rep)
	searchLSBSeq(chG, "lsb:pixels-g", rep)
	searchLSBSeq(chB, "lsb:pixels-b", rep)
}

// bmpPixelLSBFindings reads the uncompressed BMP pixel array in file
// order (the order LSB tools embed in) and searches its LSB plane.
func bmpPixelLSBFindings(data []byte, rep *StegoReport) {
	if len(data) < 54 || data[0] != 'B' || data[1] != 'M' {
		return
	}
	dataOff := int(binary.LittleEndian.Uint32(data[10:14]))
	width := int(int32(binary.LittleEndian.Uint32(data[18:22])))
	height := int(int32(binary.LittleEndian.Uint32(data[22:26])))
	if height < 0 {
		height = -height
	}
	bpp := int(binary.LittleEndian.Uint16(data[28:30]))
	compression := binary.LittleEndian.Uint32(data[30:34])
	if width <= 0 || height <= 0 || int64(width)*int64(height) > maxStegoPixels {
		rep.PixelScanNote = "bmp pixel LSB scan skipped: unsupported or oversized dimensions"
		return
	}
	if compression != 0 || (bpp != 24 && bpp != 32) {
		rep.PixelScanNote = "bmp pixel LSB scan skipped: only uncompressed 24/32-bit BMP supported"
		return
	}
	bytesPerPixel := bpp / 8
	rowSize := ((bpp*width + 31) / 32) * 4
	if dataOff < 0 || dataOff+rowSize*height > len(data) {
		rep.PixelScanNote = "bmp pixel LSB scan skipped: truncated pixel array"
		return
	}
	rep.LSBChecked = true
	seq := make([]byte, 0, width*height*bytesPerPixel)
	for row := 0; row < height; row++ {
		rowStart := dataOff + row*rowSize
		for x := 0; x < width; x++ {
			px := data[rowStart+x*bytesPerPixel : rowStart+(x+1)*bytesPerPixel]
			seq = append(seq, px[:3]...) // B,G,R (alpha at px[3] skipped)
		}
	}
	addChiSquareSignal(seq, rep)
	searchLSBSeq(seq, "lsb:bmp-file-order", rep)
}

// searchLSBSeq packs the LSB plane of one sample sequence both ways
// (MSB-first and LSB-first, the two layouts tools use) and hunts for
// readable runs: a run at offset 0 (where sequential tools start) or a
// long run anywhere (false-positive safe length).
func searchLSBSeq(seq []byte, base string, rep *StegoReport) {
	if len(seq) < 8*8 {
		return
	}
	for _, msbFirst := range []bool{true, false} {
		suffix := "-lsb"
		if msbFirst {
			suffix = "-msb"
		}
		packed := packLSB(seq, msbFirst)
		method := base + suffix
		if run := prefixRun(packed); utf8.RuneCountInString(run) >= 10 && textLike(run) {
			addStegoFinding(rep, StegoFinding{Method: method, Excerpt: run})
		}
		for _, run := range printableASCIIRuns(packed, 24) {
			if textLike(run) {
				addStegoFinding(rep, StegoFinding{Method: method, Excerpt: run})
			}
		}
		for _, run := range utf8Runs(packed, 16) {
			if textLike(run) {
				addStegoFinding(rep, StegoFinding{Method: method, Excerpt: run})
			}
		}
	}
}

func packLSB(seq []byte, msbFirst bool) []byte {
	out := make([]byte, (len(seq)+7)/8)
	for i, s := range seq {
		bit := s & 1
		if msbFirst {
			out[i/8] |= bit << (7 - uint(i%8))
		} else {
			out[i/8] |= bit << uint(i%8)
		}
	}
	return out
}

// ─── chi-square pairs-of-values (Westfeld–Pfitzmann) ─────────────────────────

func addChiSquareSignal(seq []byte, rep *StegoReport) {
	if len(seq) < 8192 {
		return
	}
	chi2, df, p := chiSquarePoV(seq)
	if df < 20 {
		return
	}
	rep.ChiSquare = chi2
	rep.ChiSquareP = p
	if p > 0.99 {
		rep.Signals = append(rep.Signals,
			fmt.Sprintf("possible LSB steganography (outguess-style): pairs-of-values chi-square p=%.3f over %d samples", p, len(seq)))
	}
}

// chiSquarePoV compares the frequencies of value pairs (2i, 2i+1).
// Sequential LSB replacement drives the two counts together, so a
// suspiciously *good* fit (chi² near 0, upper-tail p near 1) is the tell.
func chiSquarePoV(seq []byte) (chi2 float64, df int, pUpper float64) {
	var counts [256]int
	for _, s := range seq {
		counts[s]++
	}
	pairs := 0
	for i := 0; i < 256; i += 2 {
		sum := counts[i] + counts[i+1]
		if sum == 0 {
			continue
		}
		pairs++
		exp := float64(sum) / 2
		d0 := float64(counts[i]) - exp
		d1 := float64(counts[i+1]) - exp
		chi2 += d0*d0/exp + d1*d1/exp
	}
	df = pairs - 1
	if df < 1 {
		return chi2, df, 0
	}
	return chi2, df, gammaQ(float64(df)/2, chi2/2)
}

// gammaQ is the regularized upper incomplete gamma function Q(a, x),
// via the Numerical Recipes series / continued-fraction pair.
func gammaQ(a, x float64) float64 {
	if x < 0 || a <= 0 {
		return math.NaN()
	}
	if x == 0 {
		return 1
	}
	if x < a+1 {
		return 1 - gammaPSeries(a, x)
	}
	return gammaQContinuedFraction(a, x)
}

func gammaPSeries(a, x float64) float64 {
	const eps = 1e-12
	const maxIter = 1000
	lg, _ := math.Lgamma(a)
	ap := a
	sum := 1.0 / a
	del := sum
	for n := 0; n < maxIter; n++ {
		ap++
		del *= x / ap
		sum += del
		if math.Abs(del) < math.Abs(sum)*eps {
			break
		}
	}
	return sum * math.Exp(-x+a*math.Log(x)-lg)
}

func gammaQContinuedFraction(a, x float64) float64 {
	const eps = 1e-12
	const maxIter = 1000
	const fpMin = 1e-300
	lg, _ := math.Lgamma(a)
	b := x + 1 - a
	c := 1 / fpMin
	d := 1 / b
	h := d
	for i := 1; i <= maxIter; i++ {
		an := -float64(i) * (float64(i) - a)
		b += 2
		d = an*d + b
		if math.Abs(d) < fpMin {
			d = fpMin
		}
		c = b + an/c
		if math.Abs(c) < fpMin {
			c = fpMin
		}
		d = 1 / d
		del := d * c
		h *= del
		if math.Abs(del-1) < eps {
			break
		}
	}
	return math.Exp(-x+a*math.Log(x)-lg) * h
}

// ─── text extraction helpers ─────────────────────────────────────────────────

// printableStrings returns ASCII runs of at least minLen bytes plus
// UTF-8 printable runs of at least minLen runes, in order of appearance.
func printableStrings(data []byte, minLen int) []string {
	out := printableASCIIRuns(data, minLen)
	out = append(out, utf8Runs(data, minLen)...)
	return out
}

func printableASCIIRuns(data []byte, minLen int) []string {
	var out []string
	start := -1
	flush := func(end int) {
		if start >= 0 && end-start >= minLen {
			out = append(out, string(data[start:end]))
		}
		start = -1
	}
	for i, b := range data {
		if b >= 0x20 && b <= 0x7E {
			if start < 0 {
				start = i
			}
		} else {
			flush(i)
		}
	}
	flush(len(data))
	return out
}

// utf8Runs returns maximal runs of printable runes (valid UTF-8 only)
// of at least minRunes runes. ASCII text qualifies too; callers dedupe.
func utf8Runs(data []byte, minRunes int) []string {
	var out []string
	var sb strings.Builder
	runes := 0
	flush := func() {
		if runes >= minRunes {
			out = append(out, sb.String())
		}
		sb.Reset()
		runes = 0
	}
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if r == utf8.RuneError && size <= 1 {
			flush()
			data = data[1:]
			continue
		}
		if unicode.IsPrint(r) {
			sb.WriteRune(r)
			runes++
		} else {
			flush()
		}
		data = data[size:]
	}
	flush()
	return out
}

// prefixRun returns the printable run starting at byte 0 (ASCII, or a
// UTF-8 run when the first bytes are multi-byte runes).
func prefixRun(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	if data[0] >= 0x80 {
		// Try a UTF-8 run from the start.
		var sb strings.Builder
		rest := data
		for len(rest) > 0 {
			r, size := utf8.DecodeRune(rest)
			if r == utf8.RuneError && size <= 1 {
				break
			}
			if !unicode.IsPrint(r) {
				break
			}
			sb.WriteRune(r)
			rest = rest[size:]
		}
		return sb.String()
	}
	end := 0
	for end < len(data) && data[end] >= 0x20 && data[end] <= 0x7E {
		end++
	}
	return string(data[:end])
}

// textLike is a cheap "this looks like language/flag text, not random
// punctuation soup" gate: enough letters, and letters+spaces are a
// decent share of the run.
func textLike(s string) bool {
	letters, digits, spaces, total := 0, 0, 0, 0
	for _, r := range s {
		total++
		switch {
		case unicode.IsLetter(r):
			letters++
		case unicode.IsDigit(r):
			digits++
		case r == ' ':
			spaces++
		}
	}
	if total == 0 || letters < 4 {
		return false
	}
	return (letters+spaces)*100 >= total*35 && (letters+digits) >= 4
}

// cleanTextBytes renders bytes as readable text: invalid UTF-8 and
// non-printable runes become spaces, whitespace is collapsed.
func cleanTextBytes(b []byte) string {
	var sb strings.Builder
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size <= 1 {
			sb.WriteByte(' ')
			b = b[1:]
			continue
		}
		if unicode.IsPrint(r) {
			sb.WriteRune(r)
		} else {
			sb.WriteByte(' ')
		}
		b = b[size:]
	}
	return cleanWhitespace(sb.String())
}

func cleanWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// truncateRunes caps s at maxRunes runes without splitting a rune.
func truncateRunes(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	out := make([]rune, 0, maxRunes)
	for _, r := range s {
		if len(out) >= maxRunes {
			break
		}
		out = append(out, r)
	}
	return string(out)
}
