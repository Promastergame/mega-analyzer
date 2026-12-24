package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkid"
	"mega-analyzer/pkg/internal/types"
)

func TestAPKiDCompilerCardsCollapseWithoutHidingPacker(t *testing.T) {
	rep := &apkid.Report{}
	for i := 1; i <= 65; i++ {
		rep.Matches = append(rep.Matches, apkid.Match{ID: "compiler.d8_r8", Name: "d8 / r8", Category: apkid.CategoryCompiler, File: fmt.Sprintf("classes%d.dex", i)})
	}
	rep.Matches = append(rep.Matches, apkid.Match{ID: "packer.bangcle", Name: "Bangcle", Category: apkid.CategoryPacker, File: "classes.dex"})
	items := apkidArtifactFindings(rep, nil)
	if len(items) != 2 || len(rep.Matches) != 66 {
		t.Fatalf("expected compiler summary plus independent packer with raw evidence intact: %+v", items)
	}
	var summary, packer *types.ArtifactFinding
	for i := range items {
		if slices.Contains(items[i].Stages, "apkid-id: compiler.summary") {
			summary = &items[i]
		} else {
			packer = &items[i]
		}
	}
	if summary == nil || summary.Severity != types.SeverityInfo || !strings.Contains(summary.Description, "65 signature hits across 65 entries") || !slices.Contains(summary.Stages, "target: classes65.dex") {
		t.Fatalf("compiler source coverage missing: %+v", summary)
	}
	if packer == nil || packer.Severity != types.SeverityHigh {
		t.Fatalf("packer severity blended with compiler: %+v", packer)
	}
}
