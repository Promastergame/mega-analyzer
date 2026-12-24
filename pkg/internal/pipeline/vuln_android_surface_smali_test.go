package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/types"
)

func runAndroidSurface(t *testing.T, content string) []types.Match {
	t.Helper()
	class, err := parser.NewSmaliParser(content).Parse()
	if err != nil {
		t.Fatal(err)
	}
	ctx := createDetectorCtx("smali/com/app/Surface.smali", []byte(content), types.FileTypeSmali)
	ctx.Class = class
	analysis := types.NewFileAnalysis(ctx.Path, ctx.FileType, int64(len(content)))
	NewVulnAndroidSurfaceDetector().Detect(ctx, analysis)
	return analysis.Matches
}

func TestJSBridgeCapabilityInventory_CommandExec(t *testing.T) {
	matches := runAndroidSurface(t, `.class public Lcom/app/Bridge;
.super Ljava/lang/Object;
.method public run(Ljava/lang/String;)V
    .annotation runtime Landroid/webkit/JavascriptInterface;
    .end annotation
    invoke-virtual {v0, p1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
    return-void
.end method`)
	if len(matches) != 1 {
		t.Fatalf("expected 1 match, got %d", len(matches))
	}
	m := matches[0]
	if m.Category != types.CategoryWebViewJSBridge {
		t.Errorf("category = %v, want %v (pattern=%q, method=%q, severity=%v)", m.Category, types.CategoryWebViewJSBridge, m.Pattern, m.MethodName, m.Severity)
	}
	if !m.IsCritical {
		t.Errorf("IsCritical = %v, want true for command execution (pattern=%q, method=%q, severity=%v)", m.IsCritical, m.Pattern, m.MethodName, m.Severity)
	}
	if m.Severity != types.SeverityCritical {
		t.Errorf("Severity = %v, want Critical (pattern=%q, method=%q)", m.Severity, m.Pattern, m.MethodName)
	}
	if m.MethodName != "run" {
		t.Errorf("MethodName = %q, want run", m.MethodName)
	}
	if !strings.Contains(m.Pattern, "command execution") {
		t.Errorf("Pattern = %q, expected to contain 'command execution'", m.Pattern)
	}
}

func TestJSBridgeCapabilityInventory_Safe(t *testing.T) {
	matches := runAndroidSurface(t, `.class public Lcom/app/SafeBridge;
.super Ljava/lang/Object;
.method public getAppVersion()Ljava/lang/String;
    .annotation runtime Landroid/webkit/JavascriptInterface;
    .end annotation
    const-string v0, "1.0.0"
    return-object v0
.end method`)
	if len(matches) != 1 {
		t.Fatalf("expected 1 match, got %d", len(matches))
	}
	m := matches[0]
	if m.Category != types.CategoryWebViewJSBridge {
		t.Errorf("category = %v, want %v (pattern=%q, method=%q, severity=%v)", m.Category, types.CategoryWebViewJSBridge, m.Pattern, m.MethodName, m.Severity)
	}
	if m.IsCritical {
		t.Errorf("IsCritical = %v, want false for safe bridge (pattern=%q, method=%q, severity=%v)", m.IsCritical, m.Pattern, m.MethodName, m.Severity)
	}
	if m.Severity != types.SeverityMedium {
		t.Errorf("Severity = %v, want Medium (pattern=%q, method=%q)", m.Severity, m.Pattern, m.MethodName)
	}
}

func TestProviderOpenFileRequiresGuard(t *testing.T) {
	matches := runAndroidSurface(t, `.class public Lcom/app/Provider;
.super Landroid/content/ContentProvider;
.method public openFile(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;
    new-instance v0, Ljava/io/File;
    invoke-direct {v0, p1}, Ljava/io/File;-><init>(Ljava/lang/String;)V
    return-object v1
.end method`)
	if len(matches) != 1 {
		t.Fatalf("expected 1 match, got %d", len(matches))
	}
	m := matches[0]
	if m.Category != types.CategoryExportedComponent {
		t.Errorf("category = %v, want %v (pattern=%q, method=%q, severity=%v)", m.Category, types.CategoryExportedComponent, m.Pattern, m.MethodName, m.Severity)
	}
	if m.Severity != types.SeverityHigh {
		t.Errorf("Severity = %v, want High (pattern=%q, method=%q)", m.Severity, m.Pattern, m.MethodName)
	}
	if m.IsCritical {
		t.Errorf("IsCritical = true with High severity (pattern=%q, method=%q)", m.Pattern, m.MethodName)
	}
	if m.MethodName != "openFile" {
		t.Errorf("MethodName = %q, want openFile", m.MethodName)
	}
}

func TestUnresolvedAndroidXFileProviderPathStrategyRequiresValidation(t *testing.T) {
	matches := runAndroidSurface(t, `.class public LVE;
.super Landroid/content/ContentProvider;
.method public openFile(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;
    iget-object v0, p0, LVE;->mStrategy:Landroidx/core/content/FileProvider$PathStrategy;
    invoke-interface {v0, p1}, Landroidx/core/content/FileProvider$PathStrategy;->getFileForUri(Landroid/net/Uri;)Ljava/io/File;
    move-result-object v1
    const/4 v2, 0x1
    invoke-static {v1, v2}, Landroid/os/ParcelFileDescriptor;->open(Ljava/io/File;I)Landroid/os/ParcelFileDescriptor;
    move-result-object v2
    return-object v2
.end method`)
	if len(matches) != 1 {
		t.Fatalf("expected one unresolved provider match, got %d: %+v", len(matches), matches)
	}
	m := matches[0]
	if m.Severity != types.SeverityHigh || m.EvidenceType != "smali_provider_entrypoint" {
		t.Fatalf("unresolved PathStrategy name must not establish validation, got severity=%v metadata=%v pattern=%q", m.Severity, m.Metadata, m.Pattern)
	}
}

func TestNamedFileProviderStrategyDoesNotHideUnrelatedFileAccess(t *testing.T) {
	content := strings.ReplaceAll(r8FileProviderFixture, "LVE$a;->a(", "Landroidx/core/content/FileProvider$PathStrategy;->getFileForUri(")
	for _, tc := range []struct{ name, content string }{
		{"ignored helper result", strings.Replace(content, "    invoke-static {v1, v2}", "    iget-object v3, p0, LVE;->unsafe:Ljava/io/File;\n    invoke-static {v3, v2}", 1)},
		{"helper bypassed by branch", strings.Replace(content, "    iget-object v0", "    iget-object v1, p0, LVE;->unsafe:Ljava/io/File;\n    if-eqz p1, :open\n    iget-object v0", 1)},
		{"second open after file overwrite", strings.Replace(content, "    return-object v0", "    iget-object v1, p0, LVE;->unsafe:Ljava/io/File;\n    invoke-static {v1, v2}, Landroid/os/ParcelFileDescriptor;->open(Ljava/io/File;I)Landroid/os/ParcelFileDescriptor;\n    move-result-object v0\n    return-object v0", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "helper bypassed by branch" {
				tc.content = strings.Replace(tc.content, "    const/4 v2", "    :open\n    const/4 v2", 1)
			}
			matches := runAndroidSurface(t, tc.content)
			if len(matches) != 1 || matches[0].Severity != types.SeverityHigh {
				t.Fatalf("unvalidated file access was downgraded by an unrelated PathStrategy call: %+v", matches)
			}
		})
	}
}

func TestProviderCanonicalAPIPresenceDoesNotSuppressFinding(t *testing.T) {
	matches := runAndroidSurface(t, `.class public Lcom/app/Provider;
.super Landroid/content/ContentProvider;
.method public openFile(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;
    invoke-virtual {v0}, Ljava/io/File;->getCanonicalPath()Ljava/lang/String;
	    move-result-object v2
	    const/4 v3, 0x1
	    invoke-static {v0, v3}, Landroid/os/ParcelFileDescriptor;->open(Ljava/io/File;I)Landroid/os/ParcelFileDescriptor;
	    move-result-object v1
    return-object v1
.end method`)
	if len(matches) != 1 || matches[0].Severity != types.SeverityHigh {
		t.Fatalf("ignored canonicalization result must not establish a path guard: %+v", matches)
	}
}

func TestJSBridgeInventoryUsesExactMethodRange(t *testing.T) {
	matches := runAndroidSurface(t, `.class public Lcom/app/Bridge;
.super Ljava/lang/Object;
.method public harmless()V
    invoke-virtual {v0, v1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;
    return-void
.end method
.method public version()Ljava/lang/String;
    .annotation runtime Landroid/webkit/JavascriptInterface;
    .end annotation
    const-string v0, "1.0.0"
    return-object v0
.end method`)
	if len(matches) != 1 {
		t.Fatalf("expected 1 match, got %d: %+v", len(matches), matches)
	}
	m := matches[0]
	if m.MethodName != "version" || m.Severity != types.SeverityMedium || m.IsCritical {
		t.Fatalf("method range leaked capability: method=%q severity=%v critical=%v pattern=%q line=%d",
			m.MethodName, m.Severity, m.IsCritical, m.Pattern, m.Line)
	}
}

func TestProviderIgnoredSegmentPredicateDoesNotSuppressFinding(t *testing.T) {
	matches := runAndroidSurface(t, `.class public Lcom/app/Provider;
.super Landroid/content/ContentProvider;
.method public openFile(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;
    invoke-virtual {p1}, Landroid/net/Uri;->getLastPathSegment()Ljava/lang/String;
    move-result-object v0
    invoke-virtual {v0, v1}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z
    return-object v2
.end method`)
	if len(matches) != 1 || matches[0].Severity != types.SeverityHigh {
		t.Fatalf("ignored segment-predicate result must not establish a guard: %+v", matches)
	}
}

func TestProviderUnrelatedContainsDoesNotSuppressFinding(t *testing.T) {
	matches := runAndroidSurface(t, `.class public Lcom/app/Provider;
.super Landroid/content/ContentProvider;
.method public openFile(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;
    invoke-virtual {p1}, Landroid/net/Uri;->getLastPathSegment()Ljava/lang/String;
    move-result-object v0
    const-string v1, "debug"
    invoke-virtual {p2, v1}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z
    return-object v2
.end method`)
	if len(matches) != 1 {
		t.Fatalf("unrelated contains must not suppress finding, got %d: %+v", len(matches), matches)
	}
	m := matches[0]
	if m.MethodName != "openFile" || m.Severity != types.SeverityHigh {
		t.Fatalf("unexpected provider match: method=%q severity=%v pattern=%q", m.MethodName, m.Severity, m.Pattern)
	}
}
