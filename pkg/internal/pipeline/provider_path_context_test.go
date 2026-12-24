package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/types"
)

const r8FileProviderFixture = `.class public LVE;
.super Landroid/content/ContentProvider;
.method public openFile(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;
    iget-object v0, p0, LVE;->a:LVE$a;
    invoke-interface {v0, p1}, LVE$a;->a(Landroid/net/Uri;)Ljava/io/File;
    move-result-object v1
    const/4 v2, 0x1
    invoke-static {v1, v2}, Landroid/os/ParcelFileDescriptor;->open(Ljava/io/File;I)Landroid/os/ParcelFileDescriptor;
    move-result-object v0
    return-object v0
.end method`

const r8FileProviderStrategyFixture = `.class public LVE$b;
.super Ljava/lang/Object;
.implements LVE$a;
.method public a(Landroid/net/Uri;)Ljava/io/File;
    invoke-virtual {p1}, Landroid/net/Uri;->getEncodedPath()Ljava/lang/String;
    move-result-object v5
    iget-object v0, p0, LVE$b;->a:Ljava/util/HashMap;
    invoke-virtual {v0, v5}, Ljava/util/HashMap;->get(Ljava/lang/Object;)Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Ljava/io/File;
    new-instance v1, Ljava/io/File;
    invoke-direct {v1, v0, v5}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
    invoke-virtual {v1}, Ljava/io/File;->getCanonicalFile()Ljava/io/File;
    move-result-object v1
    invoke-virtual {v1}, Ljava/io/File;->getPath()Ljava/lang/String;
    move-result-object v2
    invoke-virtual {v0}, Ljava/io/File;->getPath()Ljava/lang/String;
    move-result-object v3
    invoke-virtual {v2, v3}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
    move-result v4
    if-nez v4, :safe
    new-instance v4, Ljava/lang/SecurityException;
    const-string v5, "Resolved path jumped beyond configured root"
    invoke-direct {v4, v5}, Ljava/lang/SecurityException;-><init>(Ljava/lang/String;)V
    throw v4
    :safe
    return-object v1
.end method`

// Independent copies of the relevant AndroidX helper instructions recovered
// from the regression APK; keep these separate from the recognition templates.
const r8ProviderTrimSlashFixture = `.method public static trim(Ljava/lang/String;)Ljava/lang/String;
    .registers 3
    invoke-virtual {v2}, Ljava/lang/String;->length()I
    move-result v0
    if-lez v0, :label_1f
    invoke-virtual {v2}, Ljava/lang/String;->length()I
    move-result v0
    add-int/lit8 v0, v0, -1
    invoke-virtual {v2, v0}, Ljava/lang/String;->charAt(I)C
    move-result v0
    const/16 v1, 47
    if-ne v0, v1, :label_1f
    invoke-virtual {v2}, Ljava/lang/String;->length()I
    move-result v0
    add-int/lit8 v0, v0, -1
    const/4 v1, 0
    invoke-virtual {v2, v1, v0}, Ljava/lang/String;->substring(II)Ljava/lang/String;
    move-result-object v2
    :label_1f
    return-object v2
.end method`

const r8ProviderBoundaryFixture = `.method public static boundary(Ljava/lang/String;Ljava/lang/String;)Z
    .registers 3
    invoke-static {v1}, LVE;->trim(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v1
    invoke-static {v2}, LVE;->trim(Ljava/lang/String;)Ljava/lang/String;
    move-result-object v2
    invoke-virtual {v1, v2}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
    move-result v0
    if-nez v0, :label_28
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    invoke-virtual {v0, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    const/16 v2, 47
    invoke-virtual {v0, v2}, Ljava/lang/StringBuilder;->append(C)Ljava/lang/StringBuilder;
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v2
    invoke-virtual {v1, v2}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z
    move-result v1
    if-eqz v1, :label_26
    goto :label_28
    :label_26
    const/4 v1, 0
    goto :label_29
    :label_28
    const/4 v1, 1
    :label_29
    return v1
.end method`

func providerPathFixtureFile(t *testing.T, path, content string, detect bool) *types.FileAnalysis {
	t.Helper()
	parser := parser.NewSmaliParser(content)
	class, err := parser.Parse()
	if err != nil {
		t.Fatal(err)
	}
	lines := parser.Lines()
	for i := range class.Methods {
		method := &class.Methods[i]
		method.Body = lines[method.LineStart-1 : method.LineEnd]
	}
	file := types.NewFileAnalysis(path, types.FileTypeSmali, int64(len(content)))
	file.SmaliClass = class
	if detect {
		ctx := createDetectorCtx(path, []byte(content), types.FileTypeSmali)
		ctx.Class = class
		NewVulnAndroidSurfaceDetector().Detect(ctx, file)
	}
	return file
}

func TestR8ProviderDelegationRequiresResolvedCanonicalRootGuard(t *testing.T) {
	normalizer := r8ProviderTrimSlashFixture
	boundary := r8ProviderBoundaryFixture
	guardedHelper := strings.Replace(r8FileProviderStrategyFixture,
		"invoke-virtual {v2, v3}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z",
		"invoke-static {v2, v3}, LVE$b;->boundary(Ljava/lang/String;Ljava/lang/String;)Z", 1) + "\n" + boundary
	for _, tc := range []struct {
		name, provider, helper string
		unsafeImplementation   bool
		wantInfo               bool
		wantMedium             bool
	}{
		{"root prefix without separator remains reviewable", r8FileProviderFixture, r8FileProviderStrategyFixture, false, false, true},
		{"fully obfuscated FileProvider and boundary strategy", r8FileProviderFixture + "\n" + normalizer, guardedHelper, false, true, false},
		{"mode failure reuses file register on throwing path", strings.Replace(r8FileProviderFixture, "    const/4 v2, 0x1", "    if-eqz p2, :invalid\n    const/4 v2, 0x1\n    goto :open\n    :invalid\n    new-instance v1, Ljava/lang/IllegalArgumentException;\n    invoke-direct {v1}, Ljava/lang/IllegalArgumentException;-><init>()V\n    throw v1\n    :open", 1) + "\n" + normalizer, guardedHelper, false, true, false},
		{"provider overwrites checked file on live path", strings.Replace(r8FileProviderFixture, "    const/4 v2, 0x1", "    iget-object v1, p0, LVE;->unsafe:Ljava/io/File;\n    const/4 v2, 0x1", 1) + "\n" + normalizer, guardedHelper, false, false, false},
		{"boundary helper with wrong separator", r8FileProviderFixture + "\n" + normalizer, strings.Replace(guardedHelper, "const/16 v2, 47", "const/16 v2, 46", 1), false, false, false},
		{"boundary helper with untrusted normalization", r8FileProviderFixture + "\n" + strings.Replace(normalizer, "add-int/lit8 v0, v0, -1", "add-int/lit8 v0, v0, -2", 1), guardedHelper, false, false, false},
		{"boundary helper with reversed parameters", r8FileProviderFixture + "\n" + normalizer, strings.Replace(guardedHelper, boundary, strings.NewReplacer("v1", "v2", "v2", "v1").Replace(boundary), 1), false, false, false},
		{"normalizer does not use argument", r8FileProviderFixture + "\n" + strings.ReplaceAll(normalizer, "v2", "v1"), guardedHelper, false, false, false},
		{"boundary result definition bypassed", r8FileProviderFixture + "\n" + normalizer, strings.Replace(strings.Replace(guardedHelper, "    invoke-static {v2, v3}", "    const/4 v4, 1\n    if-nez p1, :guard\n    invoke-static {v2, v3}", 1), "    if-nez v4, :safe", "    :guard\n    if-nez v4, :safe", 1), false, false, false},
		{"canonical file definition bypassed", r8FileProviderFixture + "\n" + normalizer, strings.Replace(strings.Replace(guardedHelper, "    invoke-virtual {v1}, Ljava/io/File;->getCanonicalFile()", "    if-nez p1, :path\n    invoke-virtual {v1}, Ljava/io/File;->getCanonicalFile()", 1), "    invoke-virtual {v1}, Ljava/io/File;->getPath()", "    :path\n    invoke-virtual {v1}, Ljava/io/File;->getPath()", 1), false, false, false},
		{"canonical path definition bypassed", r8FileProviderFixture + "\n" + normalizer, strings.Replace(strings.Replace(guardedHelper, "    invoke-virtual {v1}, Ljava/io/File;->getPath()", "    if-nez p1, :compare\n    invoke-virtual {v1}, Ljava/io/File;->getPath()", 1), "    invoke-static {v2, v3}", "    :compare\n    invoke-static {v2, v3}", 1), false, false, false},
		{"unsafe custom helper", r8FileProviderFixture, strings.Replace(r8FileProviderStrategyFixture, "if-nez v4, :safe", "goto :safe", 1), false, false, false},
		{"unrelated canonical API", r8FileProviderFixture, strings.Replace(r8FileProviderStrategyFixture, "invoke-virtual {v2, v3}, Ljava/lang/String;->startsWith", "invoke-virtual {v3, v3}, Ljava/lang/String;->startsWith", 1), false, false, false},
		{"checked file overwritten", r8FileProviderFixture, strings.Replace(r8FileProviderStrategyFixture, ":safe\n    return-object v1", ":safe\n    move-object v1, v0\n    return-object v1", 1), false, false, false},
		{"different canonical file after guard", r8FileProviderFixture, strings.Replace(r8FileProviderStrategyFixture, ":safe\n    return-object v1", ":safe\n    invoke-virtual {v0}, Ljava/io/File;->getCanonicalFile()Ljava/io/File;\n    move-result-object v1\n    return-object v1", 1), false, false, false},
		{"provider ignores validated file", strings.Replace(r8FileProviderFixture, "invoke-static {v1, v2}", "invoke-static {p1, v2}", 1), r8FileProviderStrategyFixture, false, false, false},
		{"unsafe alternate interface implementation", r8FileProviderFixture, r8FileProviderStrategyFixture, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := providerPathFixtureFile(t, "smali/VE.smali", tc.provider, true)
			if len(provider.Matches) != 1 || provider.Matches[0].Severity != types.SeverityHigh {
				t.Fatalf("expected initial unresolved provider HIGH: %+v", provider.Matches)
			}
			iface := providerPathFixtureFile(t, "smali/VE$a.smali", `.class public interface abstract LVE$a;
.super Ljava/lang/Object;
.method public abstract a(Landroid/net/Uri;)Ljava/io/File;
.end method`, false)
			helper := providerPathFixtureFile(t, "smali/VE$b.smali", tc.helper, false)
			if tc.wantInfo {
				if call, ok := providerDelegatedFileCall(&provider.SmaliClass.Methods[0]); !ok {
					t.Fatalf("caller delegation not recognized: %+v", call)
				}
			}
			result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{provider.Path: provider, iface.Path: iface}}
			p := &Pipeline{result: result, androidCodeIndex: map[string]*types.FileAnalysis{helper.Path: helper}}
			if tc.unsafeImplementation {
				unsafe := providerPathFixtureFile(t, "smali/Unsafe.smali", `.class public LUnsafe;
.super Ljava/lang/Object;
.implements LVE$a;
.method public a(Landroid/net/Uri;)Ljava/io/File;
    new-instance v0, Ljava/io/File;
    return-object v0
.end method`, false)
				result.Files[unsafe.Path] = unsafe
			}
			p.normalizeValidatedProviderDelegation()
			match := provider.Matches[0]
			if (match.Severity == types.SeverityInfo) != tc.wantInfo {
				t.Fatalf("severity=%v wantInfo=%v: %+v", match.Severity, tc.wantInfo, match)
			}
			if (match.Severity == types.SeverityMedium) != tc.wantMedium {
				t.Fatalf("severity=%v wantMedium=%v: %+v", match.Severity, tc.wantMedium, match)
			}
			if tc.wantInfo && (match.Metadata["rule_id"] != "android.provider.validated_path_delegation" || len(match.Evidence) == 0) {
				t.Fatalf("resolved helper evidence missing: %+v", match)
			}
		})
	}
}

func TestNamedFileProviderStrategyRequiresResolvedBoundaryGuard(t *testing.T) {
	named := strings.NewReplacer(
		"LVE$a;", "Landroidx/core/content/FileProvider$PathStrategy;",
		"->a(Landroid/net/Uri;)", "->getFileForUri(Landroid/net/Uri;)",
		".method public a(Landroid/net/Uri;)", ".method public getFileForUri(Landroid/net/Uri;)",
	)
	guarded := strings.Replace(r8FileProviderStrategyFixture,
		"invoke-virtual {v2, v3}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z",
		"invoke-static {v2, v3}, LVE$b;->boundary(Ljava/lang/String;Ljava/lang/String;)Z", 1) + "\n" + r8ProviderBoundaryFixture
	for _, safe := range []bool{false, true} {
		t.Run(map[bool]string{false: "unsafe implementation", true: "validated implementation"}[safe], func(t *testing.T) {
			provider := providerPathFixtureFile(t, "smali/VE.smali", named.Replace(r8FileProviderFixture)+"\n"+r8ProviderTrimSlashFixture, true)
			iface := providerPathFixtureFile(t, "smali/PathStrategy.smali", named.Replace(`.class public interface abstract LVE$a;
.super Ljava/lang/Object;
.method public abstract a(Landroid/net/Uri;)Ljava/io/File;
.end method`), false)
			helperCode := named.Replace(guarded)
			if !safe {
				helperCode = strings.Replace(helperCode, "if-nez v4, :safe", "goto :safe", 1)
			}
			helper := providerPathFixtureFile(t, "smali/VE$b.smali", helperCode, false)
			result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{provider.Path: provider, iface.Path: iface}}
			p := &Pipeline{result: result, androidCodeIndex: map[string]*types.FileAnalysis{helper.Path: helper}}
			p.normalizeValidatedProviderDelegation()
			want := types.SeverityHigh
			if safe {
				want = types.SeverityInfo
			}
			if len(provider.Matches) != 1 || provider.Matches[0].Severity != want {
				t.Fatalf("named PathStrategy validation: safe=%v want=%v matches=%+v", safe, want, provider.Matches)
			}
		})
	}
}

func TestDirectProviderOpenRequiresConnectedCanonicalBoundaryGuard(t *testing.T) {
	guarded := strings.NewReplacer(
		".class public LVE$b;", ".class public LVE;",
		".super Ljava/lang/Object;", ".super Landroid/content/ContentProvider;",
		".method public a(Landroid/net/Uri;)Ljava/io/File;", ".method public openFile(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;",
		"invoke-virtual {v2, v3}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z", "invoke-static {v2, v3}, LVE;->boundary(Ljava/lang/String;Ljava/lang/String;)Z",
		"return-object v1", "const/4 v6, 1\n    invoke-static {v1, v6}, Landroid/os/ParcelFileDescriptor;->open(Ljava/io/File;I)Landroid/os/ParcelFileDescriptor;\n    move-result-object v7\n    return-object v7",
	).Replace(r8FileProviderStrategyFixture) + "\n" + r8ProviderBoundaryFixture + "\n" + r8ProviderTrimSlashFixture
	for _, tc := range []struct {
		name, code string
		wantInfo   bool
	}{
		{"checked file reaches open", guarded, true},
		{"failed guard can reach open", strings.Replace(guarded, "if-nez v4, :safe", "goto :safe", 1), false},
		{"checked file overwritten before open", strings.Replace(guarded, "    const/4 v6, 1", "    move-object v1, v0\n    const/4 v6, 1", 1), false},
		{"opens unrelated file", strings.Replace(guarded, "invoke-static {v1, v6}, Landroid/os/ParcelFileDescriptor;->open", "invoke-static {v0, v6}, Landroid/os/ParcelFileDescriptor;->open", 1), false},
		{"separator is not slash", strings.Replace(guarded, "const/16 v2, 47", "const/16 v2, 46", 1), false},
		{"root prefix lacks boundary", strings.Replace(guarded, "invoke-static {v2, v3}, LVE;->boundary(Ljava/lang/String;Ljava/lang/String;)Z", "invoke-virtual {v2, v3}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := providerPathFixtureFile(t, "smali/VE.smali", tc.code, true)
			result := &types.AnalysisResult{Files: map[string]*types.FileAnalysis{provider.Path: provider}}
			p := &Pipeline{result: result}
			p.normalizeValidatedProviderDelegation()
			if len(provider.Matches) != 1 || (provider.Matches[0].Severity == types.SeverityInfo) != tc.wantInfo {
				t.Fatalf("direct root validation: wantInfo=%v matches=%+v", tc.wantInfo, provider.Matches)
			}
		})
	}
}
