package finding

import (
	"slices"
	"strings"
	"testing"
)

func TestNativeABIDedupePreservesVariantsAndStableIdentity(t *testing.T) {
	var items []Finding
	for _, abi := range []string{"x86_64", "arm64-v8a", "x86", "armeabi-v7a"} {
		item := FromLegacy(LegacyInput{RuleID: "native.entropy-elevated", Kind: KindInventory,
			Category: "artifact", Title: "Elevated entropy", Description: "Entropy in " + abi,
			Severity: "info", EvidenceType: "native", Evidence: "measurement " + abi,
			Location: Location{File: `C:\temp\lib\` + abi + `\libreality_transport.so`}})
		items = append(items, item)
	}
	ref := FromLegacy(LegacyInput{RuleID: "android.profile", Kind: KindInventory, Evidence: "profile"})
	ref.SupportingFindings = []string{items[0].ID, items[1].ID}
	items = append(items, ref)
	got := Dedupe(items)
	var group, profile Finding
	for _, item := range got {
		if strings.HasPrefix(item.RuleID, "native.") {
			group = item
		} else {
			profile = item
		}
	}
	if len(got) != 2 || len(group.ABIs) != 4 || len(group.Locations) != 4 || len(group.Evidence) != 4 || group.Occurrences != 4 {
		t.Fatalf("ABI details lost: %+v", group)
	}
	if NativeLibraryLabel(group) != "libreality_transport.so (arm64-v8a, armeabi-v7a, x86, x86_64)" {
		t.Fatalf("bad library label: %q", NativeLibraryLabel(group))
	}
	if !slices.Equal(profile.SupportingFindings, []string{group.ID}) {
		t.Fatalf("broken references: %+v", profile)
	}
	for _, item := range Dedupe(got) {
		if item.RuleID == group.RuleID && (item.ID != group.ID || item.Occurrences != 4) {
			t.Fatal("aggregation is not stable")
		}
	}
	items[0], items[3] = items[3], items[0]
	for _, item := range Dedupe(items) {
		if item.RuleID == group.RuleID && item.ID != group.ID {
			t.Fatal("identity depends on ABI order")
		}
	}
}

func TestNativeABIDedupeKeepsLibraryAndContainerBoundaries(t *testing.T) {
	var items []Finding
	for _, file := range []string{"lib/arm64-v8a/a.so", "lib/x86/b.so", "embedded/one.apk/lib/x86/a.so", "embedded/two.apk/lib/x86/a.so"} {
		items = append(items, FromLegacy(LegacyInput{RuleID: "native.import-exec", Kind: KindInventory, Location: Location{File: file}}))
	}
	if got := Dedupe(items); len(got) != 4 {
		t.Fatalf("unrelated libraries merged: %+v", got)
	}
	// A correlated finding spanning two libraries must retain its identity.
	items[0].Locations = append(items[0].Locations, items[1].Locations...)
	if got := Dedupe(items); len(got) != 4 || got[0].ID == "" {
		t.Fatalf("correlation identity lost: %+v", got)
	}
}

func TestGroupNativeABILeavesOtherFindingsUntouched(t *testing.T) {
	item := FromLegacy(LegacyInput{RuleID: "native.import-connect", Kind: KindInventory, Location: Location{File: "lib/x86/a.so"}})
	first := FromLegacy(LegacyInput{RuleID: "dataflow.path", Evidence: "return", Location: Location{File: "App.smali", Line: 10}})
	second := first
	second.Locations = []Location{{File: "App.smali", Line: 20}}
	imported := Finding{RuleID: "imported", Title: "No fingerprint supplied"}
	got := GroupNativeABI([]Finding{first, second, imported, item})
	if len(got) != 4 || got[0].Locations[0].Line != 10 || got[1].Locations[0].Line != 20 || got[2].Title != imported.Title {
		t.Fatalf("changed non-native sites: %+v", got)
	}
}
