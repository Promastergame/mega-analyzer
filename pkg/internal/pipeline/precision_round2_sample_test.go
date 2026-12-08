package pipeline

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/types"
)

func TestLocalAPKRound2Precision(t *testing.T) {
	const sample = "../../../viruses/ecdd92123fbe0f566c88b94965e26203c9fd99ef62c9316beede94f212cd0c25.apk"
	if _, err := os.Stat(sample); err != nil {
		t.Skip("local APK fixture unavailable")
	}
	z, err := zip.OpenReader(sample)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	piracy := NewPiracyDetectorAdapter(loadPiracyDetector())
	checked := 0
	for _, f := range z.File {
		if f.Name != "classes2.dex" {
			continue
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		p, err := apkloader.ParseDEXLazy(context.Background(), data)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		for _, c := range p.GetClasses() {
			isOID := c.ClassName == "Lnf0;" || c.ClassName == "Ltq0;" || c.ClassName == "Luj;"
			isPiracy := strings.HasPrefix(c.ClassName, "Lcom/gbwhatsapp/") || strings.HasSuffix(c.ClassName, "/dujavtainhyy;") || strings.HasSuffix(c.ClassName, "/setup/a3;")
			if !isOID && !isPiracy {
				continue
			}
			checked++
			content := apkloader.GenerateSmaliClass(c, p)
			ctx, analysis := qualityContext(c.ClassName, string(content), types.FileTypeSmali)
			ctx.Ctx = context.Background()
			if isOID {
				NewThreatIndicatorsDetector().detectIPv4(ctx, NewFileSignals(ctx.Path), analysis)
				if len(analysis.Matches) != 0 {
					t.Fatalf("OID class produced IP inventory: %s %+v", c.ClassName, analysis.Matches)
				}
			}
			if isPiracy {
				piracy.Detect(ctx, analysis)
				if len(analysis.Matches) != 0 {
					t.Fatalf("namespace/maps/JCA reference produced piracy: %s %+v", c.ClassName, analysis.Matches)
				}
			}
			if strings.HasSuffix(c.ClassName, "/setup/a3;") {
				for _, m := range runCryptoAST(t, string(content)) {
					if (strings.Contains(m.Text, "RSA/ECB") || m.Pattern == "RSA NoPadding") && (m.IsCritical || m.Severity != types.SeverityInfo) {
						t.Fatalf("manual-padded ADB signing became RSA vulnerability: %+v", m)
					}
				}
			}
		}
	}
	if checked < 100 {
		t.Fatalf("too few fixture classes checked: %d", checked)
	}
	t.Logf("checked %d OID/namespace/maps/ADB classes statically", checked)
}
