package media

import (
	"archive/zip"
	"bytes"
	"image"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenamedImageDoesNotBecomePolyglot(t *testing.T) {
	var picture bytes.Buffer
	if err := png.Encode(&picture, image.NewRGBA(image.Rect(0, 0, 16, 16))); err != nil {
		t.Fatal(err)
	}
	engine := NewForensicEngine()
	for _, name := range []string{"logo.png", "logo.webp", "logo.mp4"} {
		res := engine.Analyze(picture.Bytes(), name, name)
		if res.Classification.PrimaryFormat != TypePNG || res.Classification.IsPolyglot || res.RiskScore != 0 || res.Classification.Confidence != 1 {
			t.Fatalf("%s: filename changed classification or risk: %+v", name, res)
		}
		if res.Classification.ExtensionMismatch != (name != "logo.png") {
			t.Fatalf("%s: naming observation not retained", name)
		}
		if anomalies := GenerateReport(res, nil).Anomalies; len(anomalies) != 0 {
			t.Fatalf("%s: naming observation became anomaly: %v", name, anomalies)
		}
	}
	// A misleading extension must not suppress independently appended data.
	data := append(append([]byte(nil), picture.Bytes()...), createApkZip()...)
	res := engine.Analyze(data, "logo.webp", "logo.webp")
	if !res.Classification.ExtensionMismatch || !res.Classification.IsPolyglot || res.RiskScore < 50 {
		t.Fatalf("embedded APK lost during mismatch handling: %+v", res)
	}
}

func TestSampleBrandLogosRetainInventoryWithoutPolyglotRisk(t *testing.T) {
	sample := filepath.Join("..", "..", "viruses", "ecdd92123fbe0f566c88b94965e26203c9fd99ef62c9316beede94f212cd0c25.apk")
	z, err := zip.OpenReader(sample)
	if os.IsNotExist(err) {
		t.Skip("local static regression sample unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	count := 0
	engine := NewForensicEngine()
	for _, entry := range z.File {
		if !strings.HasPrefix(entry.Name, "assets/brand_logos/") || !strings.HasSuffix(entry.Name, ".webp") {
			continue
		}
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, readErr := io.ReadAll(io.LimitReader(r, 2<<20))
		r.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		res := engine.Analyze(data, entry.Name, entry.Name)
		if res.Classification.PrimaryFormat != TypePNG || !res.Classification.ExtensionMismatch || res.Classification.IsPolyglot || res.RiskScore != 0 {
			t.Fatalf("%s: logo still classified as structural anomaly: %+v", entry.Name, res)
		}
		count++
	}
	if count != 28 {
		t.Fatalf("checked %d brand logos, want 28", count)
	}
}
