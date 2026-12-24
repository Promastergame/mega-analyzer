package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/configs"
	"mega-analyzer/pkg/internal/types"
)

func dynLoadPrecisionFixture(t *testing.T, content string) (*FileDetectContext, *types.FileAnalysis) {
	t.Helper()
	ctx := createDetectorCtx("recovered_code/payload.dex#code/app/Loader.smali", []byte(content), types.FileTypeSmali)
	ctx.Class = parseCryptoFixture(t, content)
	analysis := types.NewFileAnalysis(ctx.Path, types.FileTypeDex, int64(len(content)))
	for i, line := range strings.Split(content, "\n") {
		if strings.Contains(line, "Ldalvik/system/") {
			match := newMatch(types.CategoryDynamicLoad, ctx.Path, i+1, "Dynamic DEX loading", "Dynamic DEX loading", true)
			match.Text = strings.TrimSpace(line)
			analysis.Matches = append(analysis.Matches, match)
		}
	}
	NewVulnDynamicLoadDetector().Detect(ctx, analysis)
	return ctx, analysis
}

func TestDynamicLoadPrecisionKeepsSeparateConstructorsAndDropsTypeDuplicates(t *testing.T) {
	ctx, analysis := dynLoadPrecisionFixture(t, `.class public Lapp/Loader;
.super Ljava/lang/Object;
.method public load(Ljava/lang/String;)V
    .locals 2
    new-instance v0, Ldalvik/system/DexClassLoader;
    invoke-direct {v0, p1, p1, p1, p1}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    invoke-virtual {v0, p1}, Ldalvik/system/DexClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    new-instance v1, Ldalvik/system/DexClassLoader;
    invoke-direct {v1, p1, p1, p1, p1}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    return-void
.end method
.method public load(Ljava/lang/String;Ljava/lang/String;)V
    .locals 1
    new-instance v0, Ldalvik/system/DexClassLoader;
    invoke-direct {v0, p2, p2, p2, p2}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    return-void
.end method`)
	suppressPresenceOnlyDynamicLoad(ctx, analysis)
	if len(analysis.Matches) != 3 {
		t.Fatalf("expected one precise finding per constructor, got %+v", analysis.Matches)
	}
	lines := make(map[int]bool)
	for _, match := range analysis.Matches {
		if match.EvidenceType != dynLoadEvidenceAST || match.MethodName != "load" || lines[match.Line] {
			t.Fatalf("constructor evidence or overload identity lost: %+v", match)
		}
		lines[match.Line] = true
	}
}

func TestDynamicLoadPrecisionPreservesReflectionAndUnsupportedCalls(t *testing.T) {
	ctx, analysis := dynLoadPrecisionFixture(t, `.class public Lapp/Loader;
.super Ljava/lang/Object;
.method public load(Ljava/lang/String;)V
    .locals 3
    const-string v2, "Ldalvik/system/DexClassLoader;"
    new-instance v0, Ldalvik/system/DexClassLoader;
    invoke-direct {v0, p1, p1, p1, p1}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    invoke-static {p1, p1, v2}, Ldalvik/system/DexFile;->loadDex(Ljava/lang/String;Ljava/lang/String;I)Ldalvik/system/DexFile;
    return-void
.end method
.method public reflect(Ljava/lang/String;)V
    const-string v0, "Ldalvik/system/PathClassLoader;"
    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
    return-void
.end method`)
	suppressPresenceOnlyDynamicLoad(ctx, analysis)
	if len(analysis.Matches) != 4 {
		t.Fatalf("reflection/unsupported operation was lost or type duplicate survived: %+v", analysis.Matches)
	}
	var constructors, reflection, dexfile int
	for _, match := range analysis.Matches {
		switch {
		case match.EvidenceType == dynLoadEvidenceAST:
			constructors++
		case strings.Contains(match.Text, "const-string"):
			reflection++
		case strings.Contains(match.Text, "->loadDex"):
			dexfile++
		}
	}
	if constructors != 1 || reflection != 2 || dexfile != 1 {
		t.Fatalf("wrong retained operation types: %+v", analysis.Matches)
	}
}

func TestDynamicLoadPrecisionPreservesUnparsedAndUnrepresentedComputedCalls(t *testing.T) {
	ctx, analysis := dynLoadPrecisionFixture(t, `.class public Lapp/Loader;
.method public load(Ljava/lang/String;)V
    new-instance v0, Ldalvik/system/DexClassLoader;
    invoke-direct {v0, p1, p1, p1, p1}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    return-void
.end method`)
	// A profile/helper may omit the AST detector: re-probing must not clear
	// computed code loading merely because no precise match was retained.
	analysis.Matches = analysis.Matches[:len(analysis.Matches)-1]
	suppressPresenceOnlyDynamicLoad(ctx, analysis)
	if len(analysis.Matches) != 2 {
		t.Fatalf("unrepresented computed load cleared: %+v", analysis.Matches)
	}
	ctx.Class = nil
	suppressPresenceOnlyDynamicLoad(ctx, analysis)
	if len(analysis.Matches) != 2 {
		t.Fatal("unparsed stream was treated as proven safe")
	}
}

func TestDynamicLoadPrecisionRefutesOnlyResolvedPrivateConstructors(t *testing.T) {
	ctx, analysis := dynLoadPrecisionFixture(t, `.class public Lapp/Loader;
.method public load()V
    const-string v1, "/data/user/0/app/code_cache/patch.dex"
    new-instance v0, Ldalvik/system/DexClassLoader;
    invoke-direct {v0, v1, v1, v1, v1}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    return-void
.end method`)
	suppressPresenceOnlyDynamicLoad(ctx, analysis)
	if len(analysis.Matches) != 0 {
		t.Fatalf("resolved private path resurrected by type presence: %+v", analysis.Matches)
	}
}

func TestDefaultDeviceKeywordsKeepCallsAndReflectionButDropDeclarations(t *testing.T) {
	content := `.class public Lapp/Device;
.field phone:Landroid/telephony/TelephonyManager;
.method public getIMEI(Landroid/telephony/TelephonyManager;)Ljava/lang/String;
    check-cast p1, Landroid/telephony/TelephonyManager;
    invoke-virtual {p1}, Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;
    move-result-object v0
    const-string v1, "getSubscriberId"
    return-object v0
.end method`
	ctx := createDetectorCtx("smali/app/Device.smali", []byte(content), types.FileTypeSmali)
	ctx.Class = parseCryptoFixture(t, content)
	analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(content)))
	detector := NewCustomKeywordDetector()
	detector.Detect(ctx, analysis)
	suppressPresenceOnlyDynamicLoad(ctx, analysis)
	if len(analysis.Matches) != 2 {
		t.Fatalf("expected actual device call and reflection string, got %+v", analysis.Matches)
	}
	for _, match := range analysis.Matches {
		if match.Pattern != "getdeviceid" && match.Pattern != "getsubscriberid" {
			t.Fatalf("type/declaration noise survived: %+v", match)
		}
	}
}

func TestDefaultLoaderKeywordsYieldToPreciseConstructor(t *testing.T) {
	content := `.class public Lapp/Loader;
.method public load(Ljava/lang/String;)V
    new-instance v0, Ldalvik/system/DexClassLoader;
    invoke-direct {v0, p1, p1, p1, p1}, Ldalvik/system/DexClassLoader;-><init>(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/ClassLoader;)V
    invoke-virtual {v0, p1}, Ldalvik/system/DexClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
    return-void
.end method`
	ctx, analysis := dynLoadPrecisionFixture(t, content)
	NewCustomKeywordDetector().Detect(ctx, analysis)
	suppressPresenceOnlyDynamicLoad(ctx, analysis)
	if len(analysis.Matches) != 1 || analysis.Matches[0].EvidenceType != dynLoadEvidenceAST {
		t.Fatalf("built-in keyword duplicate survived constructor evidence: %+v", analysis.Matches)
	}
}

func TestCustomKeywordListsAndSeverityOverridesRemainUntouched(t *testing.T) {
	content := ".class public Lapp/Device;\n.field phone:Landroid/telephony/TelephonyManager;\n"
	ctx := createDetectorCtx("smali/app/Device.smali", []byte(content), types.FileTypeSmali)
	ctx.Class = parseCryptoFixture(t, content)
	for _, data := range [][]byte{
		configs.CustomKeywords(), // even an exact copy is explicitly user-loaded
		[]byte(`[{"pattern":"telephonymanager","tag":"device","severity":"critical"}]`),
	} {
		analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(content)))
		NewCustomKeywordDetectorWithLoader(&BytesKeywordLoader{Data: data}).Detect(ctx, analysis)
		before := len(analysis.Matches)
		suppressPresenceOnlyDynamicLoad(ctx, analysis)
		if before != 1 || len(analysis.Matches) != before || analysis.Matches[0].Metadata["keyword_source"] == "builtin_default" {
			t.Fatalf("explicit user keyword intent was discarded: %+v", analysis.Matches)
		}
	}
}
