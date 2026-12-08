package pipeline

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

const embeddedOrderAPIClass = `.class public Lcom/example/%s;
.super Ljava/lang/Object;

.method public static run()V
    .locals 1
    const-string v0, "accessibilitynodeinfo"
    invoke-static {v0}, Landroid/view/accessibility/AccessibilityNodeInfo;->obtain(Landroid/view/accessibility/AccessibilityNodeInfo;)Landroid/view/accessibility/AccessibilityNodeInfo;
    move-result-object v0
    return-void
.end method
`

// One class in the middle of the scan extends AccessibilityService. The
// accessibility detector emits API references only once such a subclass was
// seen, so the classes before it and after it must get different results in
// every run, whatever the worker pool's scheduling does.
const embeddedOrderSubclass = `.class public Lcom/example/B;
.super Landroid/accessibilityservice/AccessibilityService;

.method public onAccessibilityEvent(Landroid/view/accessibility/AccessibilityEvent;)V
    .locals 0
    return-void
.end method
`

func embeddedOrderUnit(name, ir string) embeddedCodeClass {
	return embeddedCodeClass{
		path: "recovered_code/0123.dex#code/com/example/" + name + ".smali", ir: []byte(ir),
		class: &types.SmaliClass{Name: "Lcom/example/" + name + ";"}, signaturesOnly: true,
	}
}

func countEmbeddedContext(file *types.FileAnalysis, prefix string) int {
	if file == nil {
		return 0
	}
	n := 0
	for _, m := range file.Matches {
		if strings.HasPrefix(m.Context, prefix) {
			n++
		}
	}
	return n
}

// The recovered-DEX scan runs classes on a worker pool. Detectors whose output
// depends on APK-wide state built by earlier files are deferred to the
// sequential commit step, so their state advances in class order exactly as it
// did in the sequential scan this pool replaced.
func TestEmbeddedScanRunsOrderStatefulDetectorsInClassOrder(t *testing.T) {
	p := newDeobfTestPipeline(t)
	var accessibility *AccessibilityAbuseDetector
	for _, detector := range p.allDetectors() {
		if found, ok := detector.(*AccessibilityAbuseDetector); ok {
			accessibility = found
		}
	}
	if accessibility == nil || !isOrderStateful(accessibility) {
		t.Fatal("the accessibility detector must be registered as order-stateful")
	}

	// 96 API-only classes, the subclass, 96 more API-only classes: enough units
	// for several workers to overtake each other between rounds.
	var classes []embeddedCodeClass
	for i := 0; i < 96; i++ {
		classes = append(classes, embeddedOrderUnit(fmt.Sprintf("A%03d", i), fmt.Sprintf(embeddedOrderAPIClass, fmt.Sprintf("A%03d", i))))
	}
	classes = append(classes, embeddedOrderUnit("B", embeddedOrderSubclass))
	for i := 0; i < 96; i++ {
		classes = append(classes, embeddedOrderUnit(fmt.Sprintf("C%03d", i), fmt.Sprintf(embeddedOrderAPIClass, fmt.Sprintf("C%03d", i))))
	}
	index := &embeddedCodeIndex{classes: classes, source: "recovered_code/0123.dex", hash: "0123"}
	work := embeddedCodeWork{payload: embeddedCodePayload{source: "recovered_code/0123.dex"}}

	for round := 0; round < 3; round++ {
		p.result = types.NewAnalysisResult("recovered_code")
		// The manifest pass has already recorded the service binding; no
		// subclass has been seen when the recovered code is scanned.
		accessibility.state.hasAccessibilityService = true
		accessibility.state.hasAccessibilitySubclass = false

		p.scanEmbeddedDEXIndex(context.Background(), index, work)

		before, after := 0, 0
		for path, file := range p.result.Files {
			switch {
			case strings.Contains(path, "/A"):
				before += countEmbeddedContext(file, "AccessibilityService API: ")
			case strings.Contains(path, "/C"):
				after += countEmbeddedContext(file, "AccessibilityService API: ")
			}
		}
		subclass := p.result.Files["recovered_code/0123.dex#code/com/example/B.smali"]
		if countEmbeddedContext(subclass, "Custom AccessibilityService implementation") < 1 {
			t.Fatalf("round %d: the AccessibilityService subclass was not reported", round)
		}
		if before != 0 || after != 96 {
			t.Fatalf("round %d: API references before/after the subclass = %d/%d, want 0/96 (class order)", round, before, after)
		}
	}
}
