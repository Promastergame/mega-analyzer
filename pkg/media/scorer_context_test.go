package media

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func TestZIPRangeWordingDoesNotInferArchiveStartOrAppendedMedia(t *testing.T) {
	var archive bytes.Buffer
	w := zip.NewWriter(&archive)
	entry, err := w.Create("config.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("configuration")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range [][]byte{nil, []byte("arbitrary prefix without a media header")} {
		data := append(append([]byte(nil), prefix...), archive.Bytes()...)
		signals := NewDetector().detectZipEOCD(data)
		if len(signals) != 1 || signals[0].Offset != 0 {
			t.Fatalf("fixture no longer exercises whole-input ZIP range semantics: %+v", signals)
		}
		scorer := NewScorer()
		class := Classification{PrimaryFormat: TypeMP4}
		region := Region{Signals: signals, FusedSeverity: .3, FusedConfidence: 1}
		before := scorer.Score(class, []Region{region}, GlobalStats{})
		annotated := scorer.AnnotateRegions([]Region{region}, class)
		reason := annotated[0].Reason
		if !strings.Contains(reason, "analysis range begins at 0x0") ||
			!strings.Contains(reason, "does not establish the archive's start") ||
			strings.Contains(reason, "appended archive") || strings.Contains(reason, "ZIP archive structure at 0x0") {
			t.Fatalf("range offset was treated as archive placement: %s", reason)
		}
		if got := scorer.Score(class, annotated, GlobalStats{}); got != before {
			t.Fatalf("wording change altered structural score: before=%v after=%v", before, got)
		}
	}
}

func TestNonzeroZIPRangeAndEntropyStayStructuralObservations(t *testing.T) {
	scorer := NewScorer()
	region := Region{Signals: []Signal{
		{Type: SignalZIPEOCD, Offset: 2451, Value: "Valid"},
		{Type: SignalHighEntropy, Metadata: SignalMetadata{EntropyScore: 7.83}},
	}}
	reason := scorer.AnnotateRegions([]Region{region}, Classification{PrimaryFormat: TypeUnknown})[0].Reason
	for _, required := range []string{"analysis range at 0x993", "placement relative to any valid media stream is not established", "entropy alone does not identify how the bytes were produced"} {
		if !strings.Contains(reason, required) {
			t.Fatalf("structural observation lost its scope %q: %s", required, reason)
		}
	}
	for _, unsupported := range []string{"appended archive", "encrypted", "hidden payload", "embedded installable"} {
		if strings.Contains(reason, unsupported) {
			t.Fatalf("structural observation inferred %q: %s", unsupported, reason)
		}
	}
}

func TestForeignMagicDistinguishesFileStartFromInteriorMarker(t *testing.T) {
	scorer := NewScorer()
	for _, tc := range []struct {
		offset int
		want   string
	}{
		{0, "ZIP signature at offset 0x0 differs from the classified MP4 format"},
		{32, "ZIP signature at 0x20 in data classified as MP4"},
	} {
		reason := scorer.AnnotateRegions([]Region{{Signals: []Signal{{Type: SignalMagic, Value: "zip", Offset: tc.offset}}}}, Classification{PrimaryFormat: TypeMP4})[0].Reason
		if !strings.Contains(reason, tc.want) || strings.Contains(reason, "hidden payload") || strings.Contains(reason, "inside a MP4 file") {
			t.Fatalf("foreign marker was described as verified payload/media: %s", reason)
		}
	}
}
