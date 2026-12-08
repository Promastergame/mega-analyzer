package piracy

import (
	"context"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestNamespaceReferencesAndMapsAreNotDistribution(t *testing.T) {
	d, err := NewDetectorFromFile(findPiracyConfigPathForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		text, source string
		want         bool
	}{
		{`.class public Lcom/gbwhatsapp/adapter/AbstractWorker585;\n.super Ljava/lang/Object;`, "GB WhatsApp", false},
		{`.field public static Companion:Lcom/gbwhatsapp/adapter/AbstractWorker585$Companion;`, "GB WhatsApp", false},
		{`invoke-direct {v0}, Lcom/gbwhatsapp/adapter/AbstractWorker585;-><init>()V`, "GB WhatsApp", false},
		{`const-string v0, "https://gbwhatsapp.net/download"`, "GB WhatsApp", true},
		{`const-string v0, "百度地图"`, "Baidu", false},
		{`const-string v0, "百度地图"; const-string v1, "https://apk.baidu.com/app.apk"`, "Baidu", true},
		{`const-string v0, "keyGen.generateKeyPair()"`, "crack_indicator", false},
		{`const-string v0, "Alg.Alias.KeyGenerator.AES"`, "crack_indicator", false},
		{`const-string v0, "keygen"`, "crack_indicator", true},
		{`const-string v0, "keyGen.generateKeyPair()"; const-string v1, "keygen"`, "crack_indicator", true},
	} {
		res, err := d.Analyze(context.Background(), "classes2.dex#code/Example.smali", []byte(tc.text), types.FileTypeSmali)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range res.Findings {
			found = found || f.Source == tc.source && f.Type != "path"
		}
		if found != tc.want {
			t.Errorf("%q: source=%s found=%v want=%v: %+v", tc.text, tc.source, found, tc.want, res.Findings)
		}
	}
}
