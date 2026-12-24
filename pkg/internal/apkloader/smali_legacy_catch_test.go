package apkloader

import (
	"strings"
	"testing"
)

func TestLegacySharedCatchLabels(t *testing.T) {
	const firstLabel = ":catch_0_2"
	const duplicateLabels = `    :catch_0_2
    :other_handler_name
    .line 20
    :catch_0_2`
	const source = `.class public LExample;
.super Ljava/lang/Object;
.method public static run()V
    .registers 1
    :try_start_0
    const/4 v0, 0x0
    throw v0
    :try_end_0
` + duplicateLabels + `
    move-exception v0
    return-void
    .catch Ljava/lang/NullPointerException; {:try_start_0 .. :try_end_0} :catch_0_2
    .catch Ljava/lang/IllegalStateException; {:try_start_0 .. :try_end_0} :catch_0_2
.end method
`
	root := writeSmaliTree(t, "Example.smali", source)
	if diagnostics := ValidateSmaliTree(root); len(diagnostics) > 0 {
		t.Fatalf("legacy labels should pass preflight: %+v", diagnostics)
	}
	dex, _, err := AssembleSmaliText("Example.smali", source, 0)
	if err != nil {
		t.Fatalf("assemble legacy labels: %v", err)
	}
	parsed, err := ParseDEXBytes(dex)
	if err != nil {
		t.Fatalf("parse rebuilt DEX: %v", err)
	}
	class := parsed.FindClassByName("LExample;")
	if class == nil {
		t.Fatal("rebuilt DEX missing class")
	}
	method := findMethod(class, "run")
	if method == nil || method.Code == nil || len(method.Code.Tries) != 1 {
		t.Fatal("rebuilt method missing shared try range")
	}
	handlers := method.Code.Tries[0].CatchHandlers
	if len(handlers) != 2 || handlers[0].HandlerAddr != handlers[1].HandlerAddr ||
		handlers[0].TypeName != "Ljava/lang/NullPointerException;" || handlers[1].TypeName != "Ljava/lang/IllegalStateException;" {
		t.Fatalf("rebuilt DEX lost the separate catch types or their shared target: %+v", handlers)
	}

	for _, tc := range []struct {
		name string
		text string
	}{
		{"ordinary label", strings.ReplaceAll(source, firstLabel, ":duplicate")},
		{"different instructions", strings.Replace(source, ".line 20", "nop", 1)},
		{"separated by payload", strings.Replace(source, ".line 20", ".array-data 1\n        0x1\n    .end array-data", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := writeSmaliTree(t, "Example.smali", tc.text)
			if diagnostics := ValidateSmaliTree(root); countCode(diagnostics, "SMALI_DUPLICATE_LABEL") != 1 {
				t.Fatalf("expected one duplicate-label diagnostic: %+v", diagnostics)
			}
			if _, _, err := AssembleSmaliText("Example.smali", tc.text, 0); err == nil || !strings.Contains(err.Error(), "duplicate label") {
				t.Fatalf("expected duplicate-label assembly error, got %v", err)
			}
		})
	}
}
