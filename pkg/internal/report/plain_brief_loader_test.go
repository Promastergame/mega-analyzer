package report

import (
	"reflect"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestPlainBriefLoaderAndPhantomEvidencePrecedeRoutineObservations(t *testing.T) {
	const binary = "lib/arm64-v8a/librenamed.so"
	item := func(rule, severity, file, snippet string) TypedFindingView {
		return TypedFindingView{RuleID: rule, Title: rule, Severity: severity, Kind: "malware",
			EvidenceItems: []finding.Evidence{finding.NewEvidence("source", "", snippet, finding.Location{File: file, Line: 12})}}
	}
	items := []TypedFindingView{
		item("native.str-ptrace", "info", "lib/arm64-v8a/libcrashreporter.so", "ptrace"),
		item("archive.nonresource_entries_skipped", "medium", "sample.apk", "859 entries omitted"),
		item("android.manifest.phantom_components", "medium", "AndroidManifest.xml", "103 manifest-declared component(s) have no class in any analyzed DEX: provider app.Missing"),
		item("legacy.suspicious_native_payload.fixture", "info", binary, "DexClassLoader"),
		item("native.import-mprotect", "info", binary, "mprotect() import"),
		item("native.elf-section-entropy-measurement", "info", binary, "peak_window_entropy=7.963/8"),
		item("zip.shadowed_critical_entries", "high", "sample.apk", "Shadowed critical entries"),
	}
	before := append([]TypedFindingView(nil), items...)
	for _, lang := range []Language{"en", "ru"} {
		sources := prioritizeBriefSources(items, nil, lang)
		if len(sources) != 4 || sources[0].Detail != "zip.shadowed_critical_entries" || sources[1].Location.File != binary || !strings.Contains(sources[1].Detail, "DexClassLoader + mprotect") || !strings.HasPrefix(sources[2].Detail, "103 ") || sources[3].Detail != "archive.nonresource_entries_skipped" {
			t.Fatalf("lost independent loader/manifest sources: %+v", sources)
		}
		if !strings.Contains(sources[1].Detail, lang.pick("execution unverified", "выполнение не подтверждено")) {
			t.Fatal("reference summary claimed execution")
		}
	}
	if !reflect.DeepEqual(before, items) {
		t.Fatal("overview ranking mutated canonical finding views")
	}
}

func TestPlainBriefNativeLoaderRequiresEvidenceInTheSameBinary(t *testing.T) {
	for _, split := range []bool{false, true} {
		for _, missing := range []string{"loader", "mprotect", "entropy", ""} {
			var items []TypedFindingView
			for _, ref := range []struct{ name, rule, snippet string }{
				{"loader", "legacy.suspicious_native_payload.fixture", "DexClassLoader"},
				{"mprotect", "native.import-mprotect", "mprotect()"},
				{"entropy", "native.entropy-high", "entropy 7.8/8"},
			} {
				if ref.name == missing {
					continue
				}
				file := "lib/arm64-v8a/loader.so"
				if split && ref.name == "entropy" {
					file = "assets/other.apk!/lib/arm64-v8a/loader.so"
				}
				items = append(items, TypedFindingView{RuleID: ref.rule, Severity: "info",
					EvidenceItems: []finding.Evidence{finding.NewEvidence("source", "", ref.snippet, finding.Location{File: file})}})
			}
			sources := prioritizeBriefSources(items, nil, "en")
			want := 0
			if missing == "" && !split {
				want = 1
			}
			if len(sources) != want {
				t.Errorf("split=%v missing=%s: %+v", split, missing, sources)
			}
		}
	}
}

// UnityPlayer references InMemoryDexClassLoader from libunity.so as part
// of its plugin runtime; a lone loader-name string there must not take an
// Overview slot.
func TestPlainBriefSkipsLoneLoaderReferenceInUnityLibrary(t *testing.T) {
	for _, file := range []string{"lib/arm64-v8a/libunity.so", "lib/arm64-v8a/libil2cpp.so"} {
		items := []TypedFindingView{
			{RuleID: "legacy.suspicious_native_payload.fixture", Severity: "info", EvidenceItems: []finding.Evidence{
				finding.NewEvidence("native_string", "", "InMemoryDexClassLoader", finding.Location{File: file}),
			}},
		}
		if sources := prioritizeBriefSources(items, nil, "en"); len(sources) != 0 {
			t.Fatalf("lone loader reference in %s reached the overview: %+v", file, sources)
		}
	}
	// The same reference in a non-engine library still earns its slot.
	items := []TypedFindingView{
		{RuleID: "legacy.suspicious_native_payload.fixture", Severity: "info", EvidenceItems: []finding.Evidence{
			finding.NewEvidence("native_string", "", "InMemoryDexClassLoader", finding.Location{File: "lib/arm64-v8a/libmodmenu.so"}),
		}},
	}
	if sources := prioritizeBriefSources(items, nil, "en"); len(sources) != 1 {
		t.Fatalf("non-engine loader reference lost its overview slot: %+v", sources)
	}
}

func TestPlainBriefInMemoryDEXReferenceKeepsCriticalPriority(t *testing.T) {
	items := []TypedFindingView{
		{RuleID: "legacy.dynamic_load.fixture", Severity: "info", EvidenceItems: []finding.Evidence{
			finding.NewEvidence("native_string", "", "dalvik/system/InMemoryDexClassLoader", finding.Location{File: "lib/loader.so"}),
		}},
		{RuleID: "confirmed.critical", Title: "Confirmed critical behavior", Severity: "critical", EvidenceItems: []finding.Evidence{
			finding.NewEvidence("source", "", "proof", finding.Location{File: "app.smali", Line: 5}),
		}},
	}
	sources := prioritizeBriefSources(items, nil, "en")
	if len(sources) != 2 || sources[0].Detail != "Confirmed critical behavior" || !strings.HasPrefix(sources[1].Detail, "InMemoryDexClassLoader reference;") {
		t.Fatalf("critical proof or explicit in-memory reference lost: %+v", sources)
	}
}

func TestPlainBriefLoaderCorrelationUsesConcreteABIsAndContainers(t *testing.T) {
	for _, split := range []string{"", "abi", "container", "both_complete"} {
		result := types.NewAnalysisResult("fixture.apk")
		for _, ref := range []struct{ rule, snippet string }{
			{"legacy.suspicious_native_payload.fixture", "DexClassLoader"},
			{"native.import-mprotect", "mprotect()"},
			{"native.elf-section-entropy-measurement", "peak_window_entropy=7.963/8"},
		} {
			file := "assets/first.apk!/lib/arm64-v8a/loader.so"
			if ref.rule != "legacy.suspicious_native_payload.fixture" {
				switch split {
				case "abi":
					file = "assets/first.apk!/lib/armeabi-v7a/loader.so"
				case "container":
					file = "assets/second.apk!/lib/arm64-v8a/loader.so"
				}
			}
			appendRef := func(path string) {
				result.Findings = append(result.Findings, finding.FromLegacy(finding.LegacyInput{
					RuleID: ref.rule, Title: ref.rule, Kind: finding.KindInventory, Severity: "info", Category: "SUSPICIOUS_NATIVE_PAYLOAD",
					EvidenceType: "native", Evidence: ref.snippet, Location: finding.Location{File: path},
				}))
			}
			appendRef(file)
			if split == "both_complete" {
				appendRef("assets/first.apk!/lib/armeabi-v7a/loader.so")
			}
		}
		views := NewViewBuilder(result, DefaultOptions()).buildTypedFindings()
		sources := prioritizeBriefSources(views, nil, "en")
		want := 0
		if split == "" || split == "both_complete" {
			want = 1
		}
		if len(sources) != want {
			t.Fatalf("split=%s: combined evidence across ABI/container boundaries: %+v", split, sources)
		}
		if want == 1 && sources[0].Location.File != "assets/first.apk!/lib/arm64-v8a/loader.so" {
			t.Fatalf("source lost its concrete container/ABI: %+v", sources)
		}
	}
}

func TestPlainBriefLoaderSummaryDoesNotRepeatConstituentRules(t *testing.T) {
	for _, severity := range []string{"medium", "high", "critical"} {
		var items []TypedFindingView
		for _, ref := range []struct{ rule, snippet string }{
			{"legacy.suspicious_native_payload.fixture", "InMemoryDexClassLoader"},
			{"native.import-mprotect", "mprotect()"},
			{"native.entropy-high", "entropy 7.8/8"},
		} {
			sev := "info"
			if ref.rule == "legacy.suspicious_native_payload.fixture" {
				sev = severity
			}
			items = append(items, TypedFindingView{RuleID: ref.rule, Title: ref.rule, Severity: sev, Kind: "malware",
				EvidenceItems: []finding.Evidence{finding.NewEvidence("native", "", ref.snippet, finding.Location{File: "lib/arm64-v8a/loader.so"})}})
		}
		sources := prioritizeBriefSources(items, nil, "en")
		if len(sources) != 1 {
			t.Fatalf("severity=%s: repeated loader source: %+v", severity, sources)
		}
		if severity != "medium" && sources[0].Detail != items[0].Title {
			t.Fatal("generic reference summary replaced a high/critical finding")
		}
	}
}

func TestPlainBriefMediumInventoryKeepsSupportingSources(t *testing.T) {
	var items []TypedFindingView
	for _, rule := range []string{"inventory.one", "inventory.two", "inventory.three", "inventory.four", "inventory.five"} {
		items = append(items, TypedFindingView{RuleID: rule, Title: rule, Severity: "medium", Kind: "inventory",
			EvidenceItems: []finding.Evidence{finding.NewEvidence("source", "", "observation", finding.Location{File: "library.so"})}})
	}
	supporting := []briefSource{{Label: "Recovered DEX", Detail: "DEX recovered from media shards", Location: finding.Location{File: "assets/shards.bin"}}}
	if sources := prioritizeBriefSources(items, supporting, "en"); !reflect.DeepEqual(sources, supporting) {
		t.Fatalf("routine inventory displaced payload recovery: %+v", sources)
	}
}

func TestPlainBriefBuildDoesNotRepeatCuratedFirstMalwareSource(t *testing.T) {
	for _, loader := range []bool{false, true} {
		result := types.NewAnalysisResult("fixture.apk")
		if loader {
			for _, ref := range []struct{ rule, snippet string }{
				{"legacy.suspicious_native_payload.fixture", "DexClassLoader"},
				{"native.import-mprotect", "mprotect()"},
				{"native.entropy-high", "entropy 7.8/8"},
			} {
				kind, severity := finding.KindInventory, "info"
				if loaderReferenceRule(ref.rule) {
					kind, severity = finding.KindMalware, "medium"
				}
				result.Findings = append(result.Findings, finding.FromLegacy(finding.LegacyInput{
					RuleID: ref.rule, Title: ref.rule, Category: "SUSPICIOUS_NATIVE_PAYLOAD", Kind: kind, Severity: severity,
					EvidenceType: "native", Evidence: ref.snippet, Location: finding.Location{File: "lib/arm64-v8a/loader.so"},
				}))
			}
		} else {
			result.Findings = []finding.Finding{finding.FromLegacy(finding.LegacyInput{
				RuleID: "android.manifest.phantom_components", Title: "Phantom manifest components (missing from DEX)", Kind: finding.KindMalware, Severity: "medium",
				EvidenceType: "unresolved_component", Evidence: "103 manifest-declared component(s) have no class in any analyzed DEX: provider app.Missing", Location: finding.Location{File: "AndroidManifest.xml"},
			})}
		}
		view := NewViewBuilder(result, DefaultOptions()).Build()
		if len(view.PlainBrief.Sources) != 1 {
			t.Fatalf("loader=%v: first malware repeated curated evidence: %+v", loader, view.PlainBrief.Sources)
		}
	}
}

func TestPlainBriefPackingContextKeepsOverviewSlots(t *testing.T) {
	var items []TypedFindingView
	for _, rule := range []string{"native.controller", "native.adb_grant", "zip.shadowed_critical_entries", "generic.capability"} {
		kind := "malware"
		if rule == "generic.capability" {
			kind = "vulnerability"
		}
		items = append(items, TypedFindingView{RuleID: rule, Title: rule, Kind: kind, Severity: "high",
			EvidenceItems: []finding.Evidence{finding.NewEvidence("source", "", "proof", finding.Location{File: "source"})}})
	}
	for _, ref := range []struct{ rule, snippet string }{
		{"legacy.suspicious_native_payload.fixture", "DexClassLoader"},
		{"native.import-mprotect", "mprotect()"},
		{"native.entropy-high", "entropy 7.8/8"},
	} {
		items = append(items, TypedFindingView{RuleID: ref.rule, Severity: "info", Kind: "inventory",
			EvidenceItems: []finding.Evidence{finding.NewEvidence("native", "", ref.snippet, finding.Location{File: "lib/loader.so"})}})
	}
	items = append(items, TypedFindingView{RuleID: "android.manifest.phantom_components", Severity: "medium", Kind: "malware",
		EvidenceItems: []finding.Evidence{finding.NewEvidence("unresolved_component", "", "103 manifest-declared component(s) have no class in any analyzed DEX: app.Missing", finding.Location{File: "AndroidManifest.xml"})}})
	sources := prioritizeBriefSources(items, nil, "en")
	if len(sources) != 5 || sources[0].Detail != "native.controller" || !strings.HasPrefix(sources[3].Detail, "DexClassLoader + mprotect") || !strings.HasPrefix(sources[4].Detail, "103 ") {
		t.Fatalf("generic capability displaced packing context: %+v", sources)
	}
	if items[len(items)-1].Severity != "medium" || items[4].Severity != "info" {
		t.Fatal("overview relevance changed severity")
	}
}
