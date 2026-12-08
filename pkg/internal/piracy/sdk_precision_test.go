package piracy

import (
	"context"
	"testing"

	"mega-analyzer/pkg/internal/configs"
	"mega-analyzer/pkg/internal/types"
)

func TestSDKSymbolsAndDiagnosticsAreNotPiracy(t *testing.T) {
	d, err := NewDetectorFromBytes(configs.PiracySites())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, source string }{
		{"smali/com/google/common/cache/LocalCache.smali", `const-string v0, "entry was nulled"`},
		{"smali/kotlinx/coroutines/sync/MutexKt.smali", `.field private static final UNLOCKED:Lkotlinx/atomicfu/Symbol; = "_unlocked"`},
		{`classes3.dex!/smali_classes3/kotlinx/coroutines/sync/MutexKt.smali`, `.field private static final _unlocked:Ljava/lang/Object;`},
	} {
		r, err := d.Analyze(context.Background(), tc.path, []byte(tc.source), types.FileTypeSmali)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Findings) != 0 || r.IsPirated || len(r.SitesFound) != 0 || len(r.ModIndicators) != 0 {
			t.Fatalf("SDK word became piracy evidence: %s: %+v", tc.path, r)
		}
	}
	for _, tc := range []struct{ path, source string }{
		{"smali/com/example/app/Unlock.smali", `const-string v0, "premium_unlocked"`},
		{"smali/com/google/common/cache/LocalCache.smali", `const-string v0, "https://nulled.to/download/app.apk"`},
	} {
		r, err := d.Analyze(context.Background(), tc.path, []byte(tc.source), types.FileTypeSmali)
		if err != nil || len(r.Findings) == 0 {
			t.Fatalf("lost app flag or concrete distribution URL: %s: %+v, %v", tc.path, r, err)
		}
	}
}
