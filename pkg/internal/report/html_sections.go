package report

import (
	"fmt"
	"html"
	"path/filepath"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

func (r *HTMLReporter) buildSidebar(sb htmlWriter, view HTMLReportView) {
	// The sidebar brand matches the document title: standalone binary
	// targets are not APKs, so don't label their reports "APK analysis".
	logoLabel := "APK analysis"
	if view.Report.Meta.BinaryTarget {
		logoLabel = "Binary analysis"
	}
	sb.WriteString(`<aside class="sidebar" id="sidebar">`)
	sb.WriteString(`<div class="sidebar-header">`)
	sb.WriteString(fmt.Sprintf(`<div class="logo"><span class="logo-icon">%s</span><span class="logo-text">`+r.ui(logoLabel)+`</span></div>`, icon("search")))
	sb.WriteString(fmt.Sprintf(`<button class="sidebar-toggle" id="sidebar-toggle" aria-label="`+r.ui("Toggle navigation")+`">%s</button>`, icon("menu-2")))
	sb.WriteString(`</div>`)

	sb.WriteString(`<nav class="sidebar-nav">`)

	rep := view.Report
	standalone := rep.BundleAnalysis != nil && rep.BundleAnalysis.Standalone
	hasGroups := false
	for _, group := range rep.Detections.Groups {
		if group.Count > 0 {
			hasGroups = true
			break
		}
	}
	sections := []struct {
		id, iconID, label string
		count             int
		show              bool
	}{
		{"overview", "chart-bar", r.ui("Overview"), 0, true},
		{"stats", "", r.ui("Statistics"), 0, !standalone},
		{"code-recovery", "package", r.ui("Recovered code"), 0, !standalone && rep.CodeRecovery != nil},
		{"deep-links", "link", r.mdOpts.Language.pick("Deep links", "Deep links / URI-схемы"), len(rep.DeepLinks), !standalone && len(rep.DeepLinks) > 0},
		{"recovered-components", "package", r.mdOpts.Language.pick("Recovered manifest components", "Восстановленные компоненты манифеста"), len(rep.RecoveredComponents), !standalone && len(rep.RecoveredComponents) > 0},
		{"actions", "", r.ui("Actions"), 0, true},
		{"ioc-summary", "file-text", "IOC Summary", len(rep.Intelligence.IOCs), !standalone && len(rep.Intelligence.IOCs) > 0},
		{"network-indicators", "world", r.ui("Network indicators"), len(rep.NetworkIndicators), !standalone && len(rep.NetworkIndicators) > 0},
		{"finding-explanations", "file-text", r.ui("Finding details"), len(rep.TypedFindings), !standalone && (len(rep.TypedFindings) > 0 || r.result.DecisionAI != nil || r.result.SourceEvidence != nil || r.result.GNNDiagnostics != nil)},
		{"risk", "shield", r.ui("Risk by category"), 0, !standalone},
		{"fp-filter", "adjustments", r.ui("Finding filters"), 0, !standalone && r.result.FPFilterResults != nil},
		{"heatmap", "map-2", r.ui("File map"), 0, !standalone && len(view.Matches) > 0},
		{"signal-chain", "link", r.ui("Analysis stages"), 0, !standalone && (hasGroups || rep.Stats.PriorityFindings > 0)},
		{"rule-findings", "alert-hex", r.ui("Rule findings"), len(rep.RuleFindings), !standalone && len(rep.RuleFindings) > 0},
		{"banking-threats", "credit-card", r.ui("Banking threats"), len(rep.BankingThreats), !standalone && len(rep.BankingThreats) > 0},
		{"artifact-findings", "box", r.ui("Binary files"), len(rep.EngineFindings), len(rep.EngineFindings) > 0},
		{"sidecar-artifacts", "file-text", r.ui("Sidecar module artifacts"), len(rep.ArtifactFindings), len(rep.ArtifactFindings) > 0},
		{"machine-code", "cpu", r.ui("Machine code"), len(rep.MachineCodeReports), !standalone && len(rep.MachineCodeReports) > 0},
		{"media-forensics", "camera", r.ui("Media files"), len(rep.MediaReports), !standalone && len(rep.MediaReports) > 0},
		{"detections", "target", r.ui("Match groups"), rep.Stats.TotalMatches, !standalone},
		{"pattern-tree", "binary-tree", r.ui("Pattern tree"), 0, !standalone && hasGroups},
		{"hotspots", "flame", r.ui("Files to inspect"), len(rep.Hotspots), !standalone && len(rep.Hotspots) > 0},
		{"matches", "list-details", r.ui("All matches"), len(view.Matches), !standalone},
		{"piracy", "skull", r.ui("Piracy indicators"), rep.Detections.Piracy.Count, !standalone && rep.Detections.Piracy.Count > 0},
		{"confidence-chart", "trending-down", r.ui("Match priority"), 0, !standalone && (rep.Stats.PatternMatches > 0 || rep.Stats.PriorityFindings > 0)},
		{"evidence-graph", "binary-tree", r.ui("Evidence graph"), 0, rep.EvidenceGraph != nil && len(rep.EvidenceGraph.Nodes) > 0},
		{"ncer-reconcile", "network", r.ui("Event reconciliation"), 0, !standalone && rep.NcerResult != nil},
		{"artifacts", "package", r.ui("Archive contents"), 0, !standalone && rep.Artifacts != nil && rep.Artifacts.Summary.Total > 0},
	}
	for _, item := range sections {
		if !item.show || item.iconID == "" {
			continue
		}
		badge := ""
		if item.count > 0 {
			badge = fmt.Sprintf(`<span class="nav-badge">%d</span>`, item.count)
		}
		sb.WriteString(fmt.Sprintf(`<a href="#%s" class="nav-item" data-section="%s"><span class="nav-icon">%s</span><span>%s</span>%s</a>`,
			item.id, item.id, icon(item.iconID), item.label, badge))
	}

	sb.WriteString(`</nav>`)

	// Footer with theme toggle + section visibility
	sb.WriteString(`<div class="sidebar-footer">`)
	sb.WriteString(fmt.Sprintf(`<button class="theme-toggle" id="theme-toggle" title="`+r.ui("Switch theme")+`"><span class="btn-icon">%s</span><span class="btn-label">`+r.ui("Light theme")+`</span></button>`, icon("moon")))
	sb.WriteString(fmt.Sprintf(`<button class="settings-toggle" id="settings-toggle" title="`+r.ui("Section visibility")+`"><span class="btn-icon">%s</span><span class="btn-label">`+r.ui("Sections")+`</span></button>`, icon("settings")))
	sb.WriteString(`<div class="settings-panel" id="settings-panel" hidden>`)

	for _, sec := range sections {
		if !sec.show {
			continue
		}
		sb.WriteString(fmt.Sprintf(
			`<label class="settings-item"><input type="checkbox" data-section="%s" checked> %s</label>`,
			sec.id, sec.label))
	}
	sb.WriteString(`</div>`)

	sb.WriteString(`<div class="sidebar-meta">`)
	sb.WriteString(fmt.Sprintf(`<div>`+r.ui("Version %s")+`</div>`, html.EscapeString(view.Report.Meta.EngineVersion)))
	sb.WriteString(fmt.Sprintf(`<div>%s</div>`, html.EscapeString(view.Report.Meta.Duration)))
	sb.WriteString(`</div></div>`)

	sb.WriteString(`</aside>`)
}

func (r *HTMLReporter) buildHeroSection(sb htmlWriter, view HTMLReportView) {
	rep := view.Report
	sb.WriteString(`<section class="hero" id="overview"><div class="hero-content"><div class="hero-heading"><div class="hero-identity">`)
	fmt.Fprintf(sb, `<h1 class="hero-title">%s</h1>`, html.EscapeString(rep.Meta.TargetName))
	sb.WriteString(`<div class="hero-meta">`)
	if view.Report.Meta.AppPackage != "" {
		sb.WriteString(fmt.Sprintf(`<span class="meta-item"><span class="meta-icon">%s</span><span>%s</span></span>`,
			icon("device-mobile"), html.EscapeString(view.Report.Meta.AppPackage)))
	}
	if ms := view.Report.ManifestSummary; ms != nil && (ms.Activities+ms.Services+ms.Receivers+ms.Providers) > 0 {
		// Compact component inventory (the two-line view MobSF puts at the
		// top): launcher activity, languages, exported/total per kind.
		if ms.MainActivity != "" {
			sb.WriteString(fmt.Sprintf(`<span class="meta-item"><span class="meta-icon">%s</span><span>%s <code>%s</code></span></span>`,
				icon("target"), r.ui("Main Activity"), html.EscapeString(ms.MainActivity)))
		}
		if len(ms.Languages) > 0 {
			sb.WriteString(fmt.Sprintf(`<span class="meta-item"><span class="meta-icon">%s</span><span>%s: %s</span></span>`,
				icon("code"), r.ui("Languages"), html.EscapeString(strings.Join(ms.Languages, "/"))))
		}
		sb.WriteString(fmt.Sprintf(`<span class="meta-item"><span class="meta-icon">%s</span><span>`+r.ui("Exported: Activities %d/%d · Services %d/%d · Receivers %d/%d · Providers %d/%d")+`</span></span>`,
			icon("link"), ms.ExportedActivities, ms.Activities, ms.ExportedServices, ms.Services, ms.ExportedReceivers, ms.Receivers, ms.ExportedProviders, ms.Providers))
	}
	if op := view.Report.OnlineProbe; op != nil && op.Enabled {
		sb.WriteString(fmt.Sprintf(`<span class="meta-item"><span class="meta-icon">%s</span><span>%s</span></span>`,
			icon("box"), r.ui("Online probes: enabled (Firebase)")))
	}
	sb.WriteString(fmt.Sprintf(`<span class="meta-item"><span class="meta-icon">%s</span><span>`+r.ui("Profile · %s")+`</span></span>`,
		icon("adjustments"), html.EscapeString(r.mdOpts.Language.reportLabel(view.Report.Meta.Profile))))
	sb.WriteString(fmt.Sprintf(`<span class="meta-item"><span class="meta-icon">%s</span><span>%s</span></span>`,
		icon("clock"), html.EscapeString(view.Report.Meta.Timestamp)))
	if view.Report.Meta.ArtifactSHA256 != "" {
		// SHA-256 of the analyzed artifact: without it, proving that several
		// reports describe the same file is impossible.
		sha := view.Report.Meta.ArtifactSHA256
		if len(sha) > 16 {
			sha = sha[:16] + "…"
		}
		sb.WriteString(fmt.Sprintf(`<span class="meta-item" title="%s"><span class="meta-icon">%s</span><span>SHA-256 %s</span></span>`,
			html.EscapeString(view.Report.Meta.ArtifactSHA256), icon("file-code"), html.EscapeString(sha)))
	}
	sb.WriteString(`</div>`)

	sb.WriteString("</div>")
	r.buildDomainScores(sb, rep.Suspicion.Profile)
	sb.WriteString("</div>")
	r.buildPlainBrief(sb, view.Report)
	r.buildStageFlow(sb, rep.Intelligence)
	if skipped := rep.Stats.SkippedAPKResources; skipped > 0 {
		fmt.Fprintf(sb, `<p class="hero-verdict"><strong>%s</strong> %s</p>`,
			r.ui("Incomplete archive coverage."), fmt.Sprintf(r.ui("Extraction omitted %d APK resource entries."), skipped))
	}
	if rep.RiskSummary.Inconclusive {
		fmt.Fprintf(sb, `<p class="hero-verdict"><strong>`+r.ui("Partial coverage.")+`</strong> %s</p>`, html.EscapeString(r.mdOpts.Language.reportLimits(rep.RiskSummary.InconclusiveReason)))
	}

	r.buildAPKSigning(sb, rep.Meta.APKSigning)
	r.buildHashReputation(sb, rep.Meta.HashReputation)
	sb.WriteString(`</div></section>`)
}

func (r *HTMLReporter) buildStatsCards(sb htmlWriter, view HTMLReportView) {
	sb.WriteString(`<section class="stats-grid" id="stats">`)
	priorityLabel, priorityCount := "Priority matches", view.Report.Stats.PatternFlags
	if len(view.Report.TypedFindings) != 0 {
		priorityLabel, priorityCount = "High and critical findings", view.Report.Stats.PriorityFindings
	}

	stats := []struct {
		iconID, label, value, subtext, class string
	}{
		{"folder", r.ui("Primary files scanned"), fmt.Sprintf("%d", view.Report.Stats.AnalyzedFiles),
			r.archiveEntriesSubtext(view.Report.Stats.TotalFiles), ""},
		{"target", r.ui("Matches"), fmt.Sprintf("%d", view.Report.Stats.PatternMatches), r.ui("including metadata"), "accent"},
		{"alert-triangle", r.ui(priorityLabel), fmt.Sprintf("%d", priorityCount), "", ifStr(priorityCount > 0, "danger", "")},
		{"flame", r.ui("Files to inspect"), fmt.Sprintf("%d", len(view.Report.Hotspots)), "", ""},
		{"link", r.ui("Finding relations"), fmt.Sprintf("%d", view.Report.Stats.CorrelationsCount), "", ""},
	}
	if !view.Report.Meta.BinaryTarget {
		// APK/DEX analysis operates on in-memory DEX classes. They are analysis
		// units, not generated .smali files (only --decode writes those).
		// Standalone binary targets have no application classes to count.
		stats = append([]struct {
			iconID, label, value, subtext, class string
		}{stats[0]}, append([]struct {
			iconID, label, value, subtext, class string
		}{{"puzzle", r.ui("Application classes"), fmt.Sprintf("%d", view.Report.Stats.AppCodeFiles), "", ""}}, stats[1:]...)...)
	}

	for _, s := range stats {
		sb.WriteString(fmt.Sprintf(`<article class="stat-card %s">`, s.class))
		sb.WriteString(fmt.Sprintf(`<div class="stat-icon">%s</div>`, icon(s.iconID)))
		sb.WriteString(`<div class="stat-content">`)
		sb.WriteString(fmt.Sprintf(`<div class="stat-value">%s</div>`, s.value))
		sb.WriteString(fmt.Sprintf(`<div class="stat-label">%s</div>`, s.label))
		if s.subtext != "" {
			fmt.Fprintf(sb, `<div class="stat-subtext">%s</div>`, s.subtext)
		}
		sb.WriteString(`</div></article>`)
	}

	sb.WriteString(`</section>`)
}

// archiveEntriesSubtext keeps the scanned-file card honest for ZIP inputs:
// "3 of 3" read as if the analyzer had seen the whole archive, while the APK
// actually carries hundreds of entries (resource-table descendants are
// skipped before discovery). When the archive inspection ran, the subtext
// shows the real entry count instead.
func (r *HTMLReporter) archiveEntriesSubtext(totalFiles int) string {
	if r.result != nil && r.result.Run != nil && r.result.Run.APKArchive != nil && r.result.Run.APKArchive.Files > 0 {
		return fmt.Sprintf(r.ui("%d ZIP entries in archive"), r.result.Run.APKArchive.Files)
	}
	return fmt.Sprintf(r.ui("of %d in archive"), totalFiles)
}

func (r *HTMLReporter) buildQuickActions(sb htmlWriter) {
	sb.WriteString(`<section class="quick-actions" id="actions">`)
	sb.WriteString(fmt.Sprintf(`<button class="action-btn" onclick="expandAll()"><span class="btn-icon">%s</span><span class="btn-label">`+r.ui("Expand all")+`</span></button>`, icon("folder-open")))
	sb.WriteString(fmt.Sprintf(`<button class="action-btn" onclick="collapseAll()"><span class="btn-icon">%s</span><span class="btn-label">`+r.ui("Collapse all")+`</span></button>`, icon("folder")))
	sb.WriteString(fmt.Sprintf(`<button class="action-btn" onclick="openExportModal()"><span class="btn-icon">%s</span><span class="btn-label">`+r.ui("Export")+`</span></button>`, icon("download")))
	sb.WriteString(fmt.Sprintf(`<button class="action-btn" onclick="window.print()"><span class="btn-icon">%s</span><span class="btn-label">`+r.ui("Print")+`</span></button>`, icon("printer")))
	sb.WriteString(`<button class="action-btn" onclick="document.getElementById('ioc-summary')?.scrollIntoView({behavior:'smooth'})">IOC / YARA</button>`)
	sb.WriteString(fmt.Sprintf(`<button class="action-btn" onclick="copyStats()"><span class="btn-icon">%s</span><span class="btn-label">`+r.ui("Copy summary")+`</span></button>`, icon("copy")))
	sb.WriteString(fmt.Sprintf(`<button class="action-btn" onclick="toggleAllTooltips()"><span class="btn-icon">%s</span><span class="btn-label">`+r.ui("Tooltips")+`</span></button>`, icon("help-circle")))
	sb.WriteString(`</section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// NEW SECTION #5: Heatmap
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildHeatmap(sb htmlWriter, view HTMLReportView) {
	if len(view.Matches) == 0 {
		return
	}

	// Display names resolve recovered_code hash keys to the original source
	// path (registry from the same result), so File map cells show
	// "libkeepalive_engine.so (arm64-v8a)" instead of a bare hash.
	var recovered map[string]string
	if r.result != nil && r.result.CodeRecovery != nil {
		recovered = recoveredSourcePaths(r.result.CodeRecovery.Artifacts)
	}

	// Aggregate matches per file
	type fileInfo struct {
		name     string
		count    int
		critical int
	}
	fileMap := make(map[string]*fileInfo)
	for _, m := range view.Matches {
		fi, ok := fileMap[m.File]
		if !ok {
			fi = &fileInfo{name: m.File}
			fileMap[m.File] = fi
		}
		fi.count++
		if m.Critical {
			fi.critical++
		}
	}

	// Sort by count descending
	files := make([]*fileInfo, 0, len(fileMap))
	for _, fi := range fileMap {
		files = append(files, fi)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].count > files[j].count })

	maxCount := 1
	if len(files) > 0 {
		maxCount = files[0].count
	}

	// Limit to top 40 files
	if len(files) > 40 {
		files = files[:40]
	}

	sb.WriteString(`<section class="section" id="heatmap">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("File map")+`</span></h2>`, icon("map-2")))
	sb.WriteString(`<p class="section-desc">` + r.ui("Cell size reflects match count. Red marks files with priority findings.") + `</p>`)

	sb.WriteString(`<div class="heatmap-grid">`)

	for _, fi := range files {
		intensity := float64(fi.count) / float64(maxCount)
		sizeClass := "hm-sm"
		if intensity > 0.6 {
			sizeClass = "hm-lg"
		} else if intensity > 0.3 {
			sizeClass = "hm-md"
		}

		colorClass := "hm-green"
		if fi.critical > 0 {
			colorClass = "hm-red"
		} else if fi.count > maxCount/3 {
			colorClass = "hm-yellow"
		}

		displayName := friendlyFileName(recovered, fi.name)
		if source, ok := recovered[strings.ReplaceAll(fi.name, "\\", "/")]; ok {
			if _, abi := types.AndroidLibraryABI(source); abi != "" {
				displayName += " (" + abi + ")"
			}
		}
		shortName := displayName
		if len(shortName) > 20 {
			// Keep the tail (package end + file name) visible instead of
			// cutting the name off: …/a2048/MainActivity.smali.
			shortName = "..." + shortName[len(shortName)-17:]
		}

		sb.WriteString(fmt.Sprintf(
			`<div class="hm-cell %s %s" title="`+r.ui("%s&#10;Matches: %d (priority: %d)")+`" data-file="%s" data-count="%d">`,
			sizeClass, colorClass,
			html.EscapeString(displayName), fi.count, fi.critical,
			html.EscapeString(fi.name), fi.count))
		sb.WriteString(fmt.Sprintf(`<span class="hm-name">%s</span>`, html.EscapeString(shortName)))
		sb.WriteString(fmt.Sprintf(`<span class="hm-count">%d</span>`, fi.count))
		sb.WriteString(`</div>`)
	}

	sb.WriteString(`</div>`)

	// Legend
	sb.WriteString(`<div class="heatmap-legend">`)
	sb.WriteString(`<span class="legend-item"><span class="legend-dot hm-green"></span> ` + r.ui("Few matches") + `</span>`)
	sb.WriteString(`<span class="legend-item"><span class="legend-dot hm-yellow"></span> ` + r.ui("Many matches") + `</span>`)
	sb.WriteString(`<span class="legend-item"><span class="legend-dot hm-red"></span> ` + r.ui("Priority matches") + `</span>`)
	sb.WriteString(`<span class="legend-size">` + r.ui("Cell size reflects the match count") + `</span>`)
	sb.WriteString(`</div>`)

	sb.WriteString(`</section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// NEW SECTION #4 + #9: Signal Chain & Analysis Timeline
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildSignalChain(sb htmlWriter, view HTMLReportView) {
	groups := view.Report.Detections.Groups

	// Gather non-empty groups as signal stages
	type stage struct {
		iconHTML  string
		title     string
		count     int
		riskClass string
	}
	var stages []stage
	for _, g := range groups {
		if g.Count == 0 {
			continue
		}
		rc := "low"
		for _, item := range g.Items {
			if item.Critical {
				rc = "critical"
				break
			}
		}
		if rc == "low" && g.Count > 3 {
			rc = "medium"
		}
		stages = append(stages, stage{iconForGroup(g.Group), g.Title, g.Count, rc})
	}

	if len(stages) == 0 && view.Report.Stats.PriorityFindings == 0 {
		return
	}

	sb.WriteString(`<section class="section" id="signal-chain">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Analysis stages")+`</span></h2>`, icon("link")))
	sb.WriteString(`<p class="section-desc">` + r.ui("Static analysis stages and indicator distribution.") + `</p>`)

	sb.WriteString(`<div class="timeline">`)

	// Step 1: File Scanning
	sb.WriteString(`<div class="timeline-step step-complete">`)
	sb.WriteString(`<div class="step-dot">1</div>`)
	sb.WriteString(`<div class="step-content">`)
	sb.WriteString(fmt.Sprintf(`<div class="step-title"><span class="step-icon">%s</span><span>`+r.ui("File inspection")+`</span></div>`, icon("folder-open")))
	if view.Report.Meta.BinaryTarget {
		sb.WriteString(fmt.Sprintf(`<div class="step-detail">`+r.ui("Files scanned: %d.")+`</div>`,
			view.Report.Stats.AnalyzedFiles))
	} else {
		sb.WriteString(fmt.Sprintf(`<div class="step-detail">`+r.ui("Files scanned: %d. Application classes: %d.")+`</div>`,
			view.Report.Stats.AnalyzedFiles, view.Report.Stats.AppCodeFiles))
	}
	sb.WriteString(`</div></div>`)

	// Step 2: Pattern Matching
	sb.WriteString(`<div class="timeline-step step-complete">`)
	sb.WriteString(`<div class="step-dot">2</div>`)
	sb.WriteString(`<div class="step-content">`)
	sb.WriteString(fmt.Sprintf(`<div class="step-title"><span class="step-icon">%s</span><span>`+r.ui("Search matches")+`</span></div>`, icon("search")))
	sb.WriteString(fmt.Sprintf(`<div class="step-detail">`+r.ui("Pattern matches: %d. Flagged pattern matches: %d.")+`</div>`,
		view.Report.Stats.PatternMatches, view.Report.Stats.PatternFlags))
	sb.WriteString(`</div></div>`)

	// Step 3: Signal Aggregation with flow diagram
	sb.WriteString(`<div class="timeline-step step-complete">`)
	sb.WriteString(`<div class="step-dot">3</div>`)
	sb.WriteString(`<div class="step-content">`)
	sb.WriteString(fmt.Sprintf(`<div class="step-title"><span class="step-icon">%s</span><span>`+r.ui("Group by purpose")+`</span></div>`, icon("link")))
	if len(r.result.Findings) > 0 {
		fmt.Fprintf(sb, `<div class="step-detail">%s · %d</div>`, r.ui("High and critical findings"), view.Report.Stats.PriorityFindings)
	}
	if len(stages) > 0 {
		sb.WriteString(`<div class="step-detail"><div class="signal-flow">`)

		for i, s := range stages {
			sb.WriteString(fmt.Sprintf(`<div class="signal-node signal-%s">`, s.riskClass))
			sb.WriteString(fmt.Sprintf(`<span class="signal-icon">%s</span>`, s.iconHTML))
			sb.WriteString(fmt.Sprintf(`<span class="signal-label">%s</span>`, html.EscapeString(r.mdOpts.Language.reportLabel(s.title))))
			sb.WriteString(fmt.Sprintf(`<span class="signal-count">%d</span>`, s.count))
			sb.WriteString(`</div>`)

			if i < len(stages)-1 {
				sb.WriteString(`<div class="signal-arrow">+</div>`)
			}
		}
		sb.WriteString(`</div></div>`) // signal-flow and step-detail
	}

	sb.WriteString(`</div>`) // step-content
	sb.WriteString(`</div>`) // timeline-step

	sb.WriteString(`</div>`) // timeline
	sb.WriteString(`</section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// RULE FINDINGS: Permission Risks / Malware Combos
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildRuleFindingsSection(sb htmlWriter, view HTMLReportView) {
	if len(view.Report.RuleFindings) == 0 {
		return
	}

	sb.WriteString(`<section class="section" id="rule-findings">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Rule findings")+`</span></h2>`, icon("alert-hex")))
	sb.WriteString(`<p class="section-desc">` + r.ui("Threat combinations are listed here. The complete permission and observation inventory is in the JSON export (-json-export=full).") + `</p>`)

	sb.WriteString(`<div class="rule-grid">`)

	for _, rf := range view.Report.RuleFindings {
		sevClass := ruleSeverityClass(rf.Severity)
		score := "—"
		if rf.HasScore {
			value := rf.Score
			if value < 0 {
				value = 0
			}
			score = fmt.Sprintf("%d", value)
		}
		sb.WriteString(fmt.Sprintf(`<article class="rule-card %s">`, sevClass))
		sb.WriteString(`<div class="rule-card-header">`)
		sb.WriteString(fmt.Sprintf(`<span class="rule-severity %s">%s</span>`, sevClass, strings.ToUpper(rf.Severity)))
		if rf.RuleSet != "" {
			sb.WriteString(fmt.Sprintf(`<span class="rule-set">%s</span>`, html.EscapeString(rf.RuleSet)))
		}
		sb.WriteString(fmt.Sprintf(`<span class="rule-score">`+r.ui("Rule score: %s")+`</span>`, score))
		sb.WriteString(`</div>`)

		sb.WriteString(fmt.Sprintf(`<div class="rule-title">%s</div>`, html.EscapeString(rf.Name)))
		if rf.RuleID != "" {
			sb.WriteString(fmt.Sprintf(`<div class="rule-id mono">%s</div>`, html.EscapeString(rf.RuleID)))
		}
		if rf.Description != "" {
			sb.WriteString(fmt.Sprintf(`<div class="rule-desc">%s</div>`, html.EscapeString(rf.Description)))
		}
		if rf.References != "" {
			sb.WriteString(fmt.Sprintf(`<div class="rule-meta"><span class="meta-label">`+r.ui("Sources")+`</span><span>%s</span></div>`, html.EscapeString(rf.References)))
		}
		if rf.Tags != "" {
			sb.WriteString(fmt.Sprintf(`<div class="rule-meta"><span class="meta-label">`+r.ui("Tags")+`</span><span>%s</span></div>`, html.EscapeString(rf.Tags)))
		}

		sb.WriteString(`</article>`)
	}

	sb.WriteString(`</div></section>`)
}

func (r *HTMLReporter) buildBankingThreatsSection(sb htmlWriter, view HTMLReportView) {
	if len(view.Report.BankingThreats) == 0 {
		return
	}

	sb.WriteString(`<section class="section" id="banking-threats">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Banking trojan indicators")+`</span></h2>`, icon("credit-card")))
	sb.WriteString(`<p class="section-desc">` + r.ui("Rules for overlays, automated transfers, screen capture and one-time code interception.") + `</p>`)
	sb.WriteString(`<div class="rule-grid">`)

	for _, rf := range view.Report.BankingThreats {
		sevClass := ruleSeverityClass(rf.Severity)
		sb.WriteString(fmt.Sprintf(`<article class="rule-card %s banking-threat-card">`, sevClass))
		sb.WriteString(fmt.Sprintf(`<div class="rule-title">%s</div>`, html.EscapeString(rf.Name)))
		if rf.RuleID != "" {
			sb.WriteString(fmt.Sprintf(`<div class="rule-id mono">%s</div>`, html.EscapeString(rf.RuleID)))
		}
		if rf.Tags != "" {
			sb.WriteString(fmt.Sprintf(`<div class="rule-meta"><span class="meta-label">`+r.ui("Families")+`</span><span>%s</span></div>`, html.EscapeString(rf.Tags)))
		}
		if rf.References != "" {
			sb.WriteString(fmt.Sprintf(`<div class="rule-meta"><span class="meta-label">`+r.ui("Sources")+`</span><span>%s</span></div>`, html.EscapeString(rf.References)))
		}
		if rf.Description != "" {
			sb.WriteString(fmt.Sprintf(`<div class="rule-desc">%s</div>`, html.EscapeString(rf.Description)))
		}
		sb.WriteString(`</article>`)
	}

	sb.WriteString(`</div></section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// ARTIFACT FINDINGS: Native Scanning / Binary Hardening
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildArtifactFindingsSection(sb htmlWriter, view HTMLReportView) {
	if len(view.Report.ArtifactFindings) == 0 && len(view.Report.EngineFindings) == 0 {
		return
	}

	// Engine headline detections are the analyzer's own contributions
	// (dropper chain, anti-analysis archive layout, hidden strings,
	// data-flow) on binary artifacts. Sidecar module results are text
	// artifacts from auxiliary modules, so they live in their own
	// section instead of inflating the binary count.
	if len(view.Report.EngineFindings) > 0 {
		sb.WriteString(`<section class="section" id="artifact-findings">`)
		sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Binary analysis")+`</span></h2>`, icon("box")))
		sb.WriteString(`<p class="section-desc">` + r.ui("Binary inspection and hardening results.") + `</p>`)
		sb.WriteString(`<h3 class="section-subtitle">` + r.ui("Own engine detections") + `</h3>`)
		sb.WriteString(`<div class="artifact-container">`)
		for _, f := range view.Report.EngineFindings {
			r.writeArtifactCard(sb, f)
		}
		sb.WriteString(`</div></section>`)
	}

	if len(view.Report.ArtifactFindings) > 0 {
		sb.WriteString(`<section class="section" id="sidecar-artifacts">`)
		sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Sidecar module artifacts")+`</span></h2>`, icon("file-text")))
		sb.WriteString(`<p class="section-desc">` + r.ui("Text artifacts produced by auxiliary sidecar modules.") + `</p>`)
		sb.WriteString(`<div class="artifact-container">`)

		var sbom []ArtifactFindingView
		for _, f := range view.Report.ArtifactFindings {
			if strings.HasPrefix(f.Reason, "SBOM dependency:") {
				sbom = append(sbom, f)
				continue
			}
			r.writeArtifactCard(sb, f)
		}
		if len(sbom) > 0 {
			fmt.Fprintf(sb, `<details class="sbom-inventory"><summary>SBOM · %d</summary>`, len(sbom))
			for _, f := range sbom {
				r.writeArtifactCard(sb, f)
			}
			sb.WriteString(`</details>`)
		}

		sb.WriteString(`</div></section>`)
	}
}

// writeArtifactCard renders one artifact card. Shared by the engine-detection
// block and the sidecar module block of the artifact-findings section.
func (r *HTMLReporter) writeArtifactCard(sb htmlWriter, f ArtifactFindingView) {
	f = boundedPresentation(f)
	sevClass := strings.ToLower(f.Severity)
	sb.WriteString(fmt.Sprintf(`<div class="artifact-card border-%s">`, sevClass))

	// Header row
	sb.WriteString(`<div class="artifact-header">`)
	sb.WriteString(fmt.Sprintf(`<span class="badge badge-%s">%s %s</span>`, sevClass, iconForRiskClass(sevClass), strings.ToUpper(f.Severity)))
	sb.WriteString(fmt.Sprintf(`<span class="artifact-path mono">%s</span>`, html.EscapeString(filepath.Base(f.Path))))
	sb.WriteString(`</div>`)

	// Finding Reason
	sb.WriteString(fmt.Sprintf(`<div class="artifact-reason">%s</div>`, sanitizeHTMLEmoji(html.EscapeString(f.Reason))))

	// ML-Apli-Ex Stages
	if len(f.Stages) > 0 {
		sb.WriteString(`<div class="artifact-stages">`)
		sb.WriteString(`<div class="stages-title">` + r.ui("Scan stages ML-Apli-Ex") + `</div>`)
		sb.WriteString(`<ul class="stages-list">`)
		for _, stage := range f.Stages {
			sb.WriteString(fmt.Sprintf(`<li>%s</li>`, html.EscapeString(stage)))
		}
		sb.WriteString(`</ul>`)
		sb.WriteString(`</div>`)
	}

	// Payload
	if showsArtifactPayload(f) {
		sb.WriteString(`<details class="artifact-payload"><summary>` + r.mdOpts.Language.pick("Evidence", "Доказательства") + `</summary>`)
		sb.WriteString(fmt.Sprintf(`<pre class="payload-code"><code>%s</code></pre>`, html.EscapeString(f.Payload)))
		sb.WriteString(`</details>`)
	}

	sb.WriteString(`</div>`) // artifact-card
}

// showsArtifactPayload reports whether an artifact finding should display its
// masked payload block. Inventory-grade observations — a standalone numeric
// literal with no credential context, for example — carry a masked "payload"
// that dresses a build constant up as an exploit primitive; they keep the
// reason line and drop the "Derived Exploit Payload" block.
func showsArtifactPayload(f ArtifactFindingView) bool {
	if f.Payload == "" || strings.TrimSpace(f.Payload) == strings.TrimSpace(f.Reason) {
		return false
	}
	for _, s := range f.Stages {
		if s == "inventory" {
			return false
		}
	}
	return true
}

// ═══════════════════════════════════════════════════════════════════════════════
// MACHINE-CODE REPORTS: full native binary analysis
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildMachineCodeSection(sb htmlWriter, view HTMLReportView) {
	if len(view.Report.MachineCodeReports) == 0 {
		return
	}

	sb.WriteString(`<section class="section" id="machine-code">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Machine code")+`</span></h2>`, icon("cpu")))
	sb.WriteString(`<p class="section-desc">` + r.ui("Libraries and executables inside the archive.") + `</p>`)

	// The full unmasked value is only ever emitted into the DOM when the scan
	// ran with --scan-native-reveal-secrets — this checkbox just toggles its visibility,
	// it never fetches or decodes anything client-side.
	hasRevealed := false
	for _, rep := range view.Report.MachineCodeReports {
		for _, f := range rep.Findings {
			if f.PayloadFull != "" {
				hasRevealed = true
				break
			}
		}
		if hasRevealed {
			break
		}
	}
	if hasRevealed {
		sb.WriteString(`<label class="filter-checkbox-label mc-reveal-label">`)
		sb.WriteString(`<input type="checkbox" class="filter-checkbox" onchange="var c=this.checked;document.querySelectorAll('.mc-finding-payload-full').forEach(function(el){el.hidden=!c})">`)
		sb.WriteString(`<span>` + r.ui("Show sensitive data") + `</span>`)
		sb.WriteString(`</label>`)
	}

	for _, rep := range view.Report.MachineCodeReports {
		sb.WriteString(`<div class="machine-code-report">`)

		// Header
		sb.WriteString(`<div class="mc-header">`)
		sb.WriteString(fmt.Sprintf(`<span class="mc-target">%s</span>`, html.EscapeString(rep.Target)))
		sb.WriteString(fmt.Sprintf(`<span class="mc-meta">`+r.ui("%s / %s / Module score %d/100")+`</span>`, html.EscapeString(rep.Format), html.EscapeString(rep.Arch), rep.Score))
		sb.WriteString(fmt.Sprintf(`<span class="mc-verdict badge badge-%s">%s</span>`, strings.ToLower(rep.Verdict), html.EscapeString(rep.Verdict)))
		sb.WriteString(`</div>`)

		// Hardening table
		if len(rep.HardeningRows) > 0 {
			sb.WriteString(`<table class="mc-hardening"><thead><tr><th>` + r.ui("Protection mechanism") + `</th><th>` + r.ui("Status") + `</th></tr></thead><tbody>`)
			for _, hr := range rep.HardeningRows {
				sb.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%s</td></tr>`, html.EscapeString(hr.Mitigation), html.EscapeString(hr.Status)))
			}
			sb.WriteString(`</tbody></table>`)
		}

		// Stats
		sb.WriteString(`<div class="mc-stats">`)
		sb.WriteString(fmt.Sprintf(`<span>`+r.ui("Findings")+` <strong>%d</strong></span>`, rep.Stats.TotalFindings))
		sb.WriteString(fmt.Sprintf(`<span>`+r.ui("With identifier CWE: %d")+`</span>`, rep.Stats.WithCWE))
		sb.WriteString(fmt.Sprintf(`<span>`+r.ui("With reference sample: %d")+`</span>`, rep.Stats.WeaponizedPayloads))
		sb.WriteString(`</div>`)

		// PE structure (sections, entry point, TLS, overlay, signature).
		if rep.PE != nil {
			sb.WriteString(`<table class="mc-hardening"><thead><tr><th colspan="2">` + r.ui("Structure PE") + `</th></tr></thead><tbody>`)
			sb.WriteString(fmt.Sprintf(`<tr><td>`+r.ui("Entry point")+`</td><td>%s</td></tr>`, html.EscapeString(rep.PE.EntryPoint)))
			sb.WriteString(fmt.Sprintf(`<tr><td>TLS</td><td>%s</td></tr>`, html.EscapeString(rep.PE.TLS)))
			sb.WriteString(fmt.Sprintf(`<tr><td>`+r.ui("Overlay data")+`</td><td>%s</td></tr>`, html.EscapeString(rep.PE.Overlay)))
			sb.WriteString(fmt.Sprintf(`<tr><td>`+r.ui("Signature")+`</td><td>%s</td></tr>`, html.EscapeString(rep.PE.Signature)))
			sb.WriteString(`</tbody></table>`)
			if len(rep.PE.Sections) > 0 {
				sb.WriteString(`<table class="mc-hardening"><thead><tr><th>` + r.ui("Section") + `</th><th>` + r.ui("Permissions") + `</th><th>` + r.ui("Memory size") + `</th><th>` + r.ui("File size") + `</th></tr></thead><tbody>`)
				for _, s := range rep.PE.Sections {
					sb.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`,
						html.EscapeString(s.Name), html.EscapeString(s.Permissions), html.EscapeString(s.VirtualSize), html.EscapeString(s.FileSize)))
				}
				sb.WriteString(`</tbody></table>`)
			}
			for _, d := range rep.PE.Diagnostics {
				sb.WriteString(fmt.Sprintf(`<div class="mc-note">`+r.ui("Diagnostics: %s")+`</div>`, html.EscapeString(d)))
			}
		}

		// .NET assembly summary with IL callsites.
		if rep.DotNet != nil {
			sb.WriteString(`<table class="mc-hardening"><thead><tr><th colspan="2">` + r.ui("Build .NET") + `</th></tr></thead><tbody>`)
			sb.WriteString(fmt.Sprintf(`<tr><td>`+r.ui("Build")+`</td><td>%s</td></tr>`, html.EscapeString(rep.DotNet.Assembly)))
			sb.WriteString(fmt.Sprintf(`<tr><td>`+r.ui("Entry point")+`</td><td>%s</td></tr>`, html.EscapeString(rep.DotNet.EntryPoint)))
			sb.WriteString(fmt.Sprintf(`<tr><td>`+r.ui("Platform")+`</td><td>%s</td></tr>`, html.EscapeString(rep.DotNet.Framework)))
			sb.WriteString(fmt.Sprintf(`<tr><td>IL</td><td>%s</td></tr>`, html.EscapeString(rep.DotNet.ILStats)))
			sb.WriteString(`</tbody></table>`)
			if len(rep.DotNet.CallSites) > 0 {
				sb.WriteString(`<table class="mc-hardening"><thead><tr><th>` + r.ui("Caller") + `</th><th>` + r.ui("Operation") + `</th><th>` + r.ui("Target") + `</th></tr></thead><tbody>`)
				for _, cs := range rep.DotNet.CallSites {
					sb.WriteString(fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td>%s</td></tr>`,
						html.EscapeString(cs.Caller), html.EscapeString(cs.Op), html.EscapeString(cs.Target)))
				}
				sb.WriteString(`</tbody></table>`)
				if rep.DotNet.CallSitesMore > 0 {
					sb.WriteString(fmt.Sprintf(`<div class="mc-note">`+r.ui("Additional call sites in JSON: %d.")+`</div>`, rep.DotNet.CallSitesMore))
				}
			}
		}

		// Findings
		if len(rep.Findings) > 0 {
			sb.WriteString(`<div class="mc-findings">`)
			for _, f := range rep.Findings {
				sevClass := strings.ToLower(f.Severity)
				sb.WriteString(fmt.Sprintf(`<div class="mc-finding border-%s">`, sevClass))
				sb.WriteString(fmt.Sprintf(`<div class="mc-finding-title">%s</div>`, html.EscapeString(f.Title)))
				sb.WriteString(fmt.Sprintf(`<div class="mc-finding-meta">`+r.ui("%s · %s · Confidence: %s")+`</div>`, html.EscapeString(f.Category), strings.ToUpper(f.Severity), html.EscapeString(f.Confidence)))
				if f.CWE != "" {
					sb.WriteString(fmt.Sprintf(`<div class="mc-finding-cwe">CWE: %s</div>`, html.EscapeString(f.CWE)))
				}
				if f.Offset != "" {
					sb.WriteString(fmt.Sprintf(`<div class="mc-finding-offset">`+r.ui("Offset: %s")+`</div>`, html.EscapeString(f.Offset)))
				}
				if f.Description != "" {
					sb.WriteString(fmt.Sprintf(`<div class="mc-finding-desc">%s</div>`, html.EscapeString(f.Description)))
				}
				if f.Evidence != "" {
					sb.WriteString(fmt.Sprintf(`<div class="mc-finding-evidence"><code>%s</code></div>`, html.EscapeString(f.Evidence)))
				}
				if f.PayloadFull != "" {
					sb.WriteString(fmt.Sprintf(`<div class="mc-finding-payload-full" hidden>`+r.ui("Full value")+` <code>%s</code></div>`, html.EscapeString(f.PayloadFull)))
				}
				if f.Remediation != "" {
					sb.WriteString(fmt.Sprintf(`<div class="mc-finding-remediation">`+r.ui("Remediation: %s")+`</div>`, html.EscapeString(f.Remediation)))
				}
				sb.WriteString(`</div>`)
			}
			sb.WriteString(`</div>`)
		}

		sb.WriteString(`</div>`) // machine-code-report
	}

	sb.WriteString(`</section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// NEW SECTION #12: Pattern Hierarchy
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildPatternHierarchy(sb htmlWriter, view HTMLReportView) {
	groups := view.Report.Detections.Groups

	hasAny := false
	for _, g := range groups {
		if g.Count > 0 {
			hasAny = true
			break
		}
	}
	if !hasAny {
		return
	}

	sb.WriteString(`<section class="section" id="pattern-tree">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Pattern tree")+`</span></h2>`, icon("binary-tree")))
	sb.WriteString(`<p class="section-desc">` + r.ui("Matches grouped by purpose and category.") + `</p>`)

	sb.WriteString(`<div class="ptree">`)

	sb.WriteString(`<div class="ptree-branches">`)

	visibleGroups := make([]DetectionGroupView, 0, len(groups))
	for _, g := range groups {
		if g.Count != 0 || r.mdOpts.ShowEmptyGroups {
			visibleGroups = append(visibleGroups, g)
		}
	}
	for groupIndex, g := range visibleGroups {
		if g.Count == 0 && !r.mdOpts.ShowEmptyGroups {
			continue
		}
		branchConnector := "├──"
		if groupIndex == len(visibleGroups)-1 {
			branchConnector = "└──"
		}

		sb.WriteString(`<details class="ptree-branch" open>`)
		sb.WriteString(fmt.Sprintf(`<summary class="ptree-branch-header">
  <span class="ptree-connector">%s</span>
  <span class="ptree-branch-icon">%s</span>
  <span class="ptree-branch-name">%s</span>
  <span class="ptree-branch-count">`+r.ui("(matches: %d)")+`</span>
</summary>`, branchConnector, iconForGroup(g.Group), html.EscapeString(r.mdOpts.Language.reportLabel(g.Title)), g.Count))

		if len(g.Items) > 0 {
			// Group items by category preserving order
			catGroups := make(map[string][]DetectionItem)
			var catOrder []string
			for _, item := range g.Items {
				if _, seen := catGroups[item.Category]; !seen {
					catOrder = append(catOrder, item.Category)
				}
				catGroups[item.Category] = append(catGroups[item.Category], item)
			}

			sb.WriteString(`<div class="ptree-leaves">`)

			for idx, cat := range catOrder {
				items := catGroups[cat]
				connector := "├──"
				if idx == len(catOrder)-1 {
					connector = "└──"
				}
				sb.WriteString(fmt.Sprintf(`<div class="ptree-leaf-group">
  <span class="ptree-connector sub">%s</span>
  <span class="ptree-leaf-cat">%s</span>
  <span class="ptree-leaf-count">(%d)</span>
</div>`, connector, html.EscapeString(r.mdOpts.Language.reportLabel(cat)), len(items)))

				shown := 0
				for _, item := range items {
					if shown >= 5 {
						sb.WriteString(fmt.Sprintf(
							`<div class="ptree-leaf-item">    `+r.ui("└── more %d")+`</div>`,
							len(items)-5))
						break
					}
					critMark := ""
					if item.Critical {
						critMark = ` <span class="ptree-crit">●</span>`
					}
					sb.WriteString(fmt.Sprintf(
						`<div class="ptree-leaf-item">    │ <code>%s</code>%s</div>`,
						html.EscapeString(truncate(item.Pattern, 50)), critMark))
					shown++
				}
			}

			sb.WriteString(`</div>`) // ptree-leaves
		}

		sb.WriteString(`</details>`)
	}

	sb.WriteString(`</div>`) // ptree-branches
	sb.WriteString(`</div>`) // ptree
	sb.WriteString(`</section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Risk Overview (existing, preserved)
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildRiskOverview(sb htmlWriter, view HTMLReportView) {
	sb.WriteString(`<section class="section" id="risk">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Risk by category")+`</span></h2>`, icon("shield")))

	sb.WriteString(`<div class="risk-grid">`)

	// Categories Risk Bars
	sb.WriteString(`<div class="risk-chart-card">`)
	sb.WriteString(`<div class="risk-card-header">` + r.ui("Highest-severity finding in each category") + `</div>`)
	sb.WriteString(`<p>` + r.ui("Category levels reflect the most serious threat or vulnerability found.") + `</p>`)
	sb.WriteString(`<div class="risk-bars">`)
	if len(view.Report.RiskSummary.ByCategory) == 0 {
		sb.WriteString(`<p>` + r.ui("No scored threats or vulnerabilities in the inspected code.") + `</p>`)
	}

	for _, cat := range view.Report.RiskSummary.ByCategory {
		pct := int(riskToFloat(cat.Risk) * 100)
		riskCls := strings.ToLower(cat.Risk.String())
		sb.WriteString(fmt.Sprintf(`<div class="risk-bar-item">
  <span class="risk-bar-label">%s</span>
  <div class="risk-bar-track">
    <div class="risk-bar-fill risk-bar-%s" style="width:%d%%"></div>
  </div>
  <span class="risk-bar-count" title="`+r.ui("Threats and vulnerabilities: %d")+`">%s</span>
</div>`, html.EscapeString(r.mdOpts.Language.reportLabel(cat.Category)), riskCls, pct, cat.Indicators, r.mdOpts.Language.reportLabel(cat.Risk.String())))
	}

	sb.WriteString(`</div>`)
	if breakdown := view.Report.RiskSummary.Breakdown; len(breakdown) > 0 {
		sb.WriteString(`<details><summary>` + r.ui("Category scores") + `</summary><p>` + html.EscapeString(riskScoreLegend(r.mdOpts.Language)) + `</p><dl class="recovery-stats">`)
		for _, row := range breakdown {
			fmt.Fprintf(sb, `<div><dt>%s</dt><dd>%d / 100 · %s</dd></div>`, html.EscapeString(r.mdOpts.Language.reportLabel(row.Name)), row.Score, html.EscapeString(r.mdOpts.Language.reportLabel(row.Level)))
		}
		sb.WriteString(`</dl></details>`)
	} else if score := view.Report.Suspicion; score.Profile == nil && score.Score > 0 {
		fmt.Fprintf(sb, `<details><summary>`+r.ui("Score breakdown")+`</summary><dl class="recovery-stats"><div><dt>`+r.ui("Matches")+`</dt><dd>%d / 30</dd></div><div><dt>`+r.ui("Critical indicators")+`</dt><dd>%d / 30</dd></div><div><dt>`+r.ui("Piracy indicators")+`</dt><dd>%d / 25</dd></div><div><dt>`+r.ui("Confidence adjustment")+`</dt><dd>%d / 15</dd></div></dl></details>`, score.PatternMatches, score.CriticalFindings, score.PiracyIndicators, score.ConfidenceBoost)
	}
	sb.WriteString(`</div>`)

	// Key Findings
	if len(view.Report.RiskSummary.KeyFindings) > 0 {
		sb.WriteString(`<div class="findings-card">`)
		sb.WriteString(fmt.Sprintf(`<div class="risk-card-header"><span class="header-icon">%s</span><span>`+r.ui("Key findings")+`</span></div>`, icon("key")))
		sb.WriteString(`<ul class="findings-list">`)
		for _, finding := range view.Report.RiskSummary.KeyFindings {
			sb.WriteString(fmt.Sprintf(`<li>%s</li>`, sanitizeHTMLEmoji(html.EscapeString(finding))))
		}
		sb.WriteString(`</ul></div>`)
	}

	// Attack Surface
	if len(view.Report.RiskSummary.AttackSurface) > 0 {
		sb.WriteString(`<div class="surface-card">`)
		sb.WriteString(fmt.Sprintf(`<div class="risk-card-header"><span class="header-icon">%s</span><span>`+r.ui("Attack surface")+`</span></div>`, icon("crosshair")))
		sb.WriteString(`<div class="surface-tags">`)
		for _, surface := range view.Report.RiskSummary.AttackSurface {
			sb.WriteString(fmt.Sprintf(`<span class="surface-tag">%s</span>`, html.EscapeString(r.mdOpts.Language.reportLabel(surface))))
		}
		sb.WriteString(`</div></div>`)
	}

	sb.WriteString(`</div></section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Detection Groups (enhanced with context badges #1, tooltips #7)
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildDetectionGroups(sb htmlWriter, view HTMLReportView) {
	sb.WriteString(`<section class="section" id="detections">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Match groups")+`</span></h2>`, icon("target")))
	sb.WriteString(`<p class="section-desc">` + r.ui("Counts exclude library code and duplicate references.") + `</p>`)
	sb.WriteString(`<div class="groups-grid">`)

	for _, group := range view.Report.Detections.Groups {
		if group.Count == 0 && !r.mdOpts.ShowEmptyGroups {
			continue
		}

		sb.WriteString(fmt.Sprintf(`<details class="group-card" %s>`,
			ifStr(group.Count > 0, "open", "")))
		sb.WriteString(fmt.Sprintf(`<summary class="group-header">
  <span class="group-icon">%s</span>
  <span class="group-title">%s</span>
  <span class="group-count">%d</span>
</summary>`, iconForGroup(group.Group), html.EscapeString(r.mdOpts.Language.reportLabel(group.Title)), group.Count))

		if len(group.Items) > 0 {
			sb.WriteString(`<div class="group-items">`)
			for i, item := range group.Items {
				if i >= 10 {
					sb.WriteString(fmt.Sprintf(`<div class="group-more">`+r.ui("more %d")+`</div>`,
						len(group.Items)-10))
					break
				}
				criticalCls := ifStr(item.Critical, "critical", "")

				// NEW: Context badge (#1)
				ctxBadge := r.buildContextBadge(item)

				sb.WriteString(fmt.Sprintf(`<div class="group-item %s">
  <span class="item-category">%s %s</span>
  <code class="item-pattern has-tooltip" data-explanation="%s">%s</code>
  %s
  <span class="item-file">%s:%d</span>
</div>`, criticalCls,
					iconForCategoryName(item.Category), html.EscapeString(r.mdOpts.Language.reportLabel(item.Category)),
					html.EscapeString(r.getPatternExplanation(item.Category, item.Pattern)),
					html.EscapeString(truncate(item.Pattern, 60)),
					ctxBadge,
					html.EscapeString(truncate(item.File, 50)), item.Line))
			}
			sb.WriteString(`</div>`)
		}

		sb.WriteString(`</details>`)
	}

	sb.WriteString(`</div></section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Hotspots (preserved)
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildHotspotsSection(sb htmlWriter, view HTMLReportView) {
	if len(view.Report.Hotspots) == 0 {
		return
	}

	sb.WriteString(`<section class="section" id="hotspots">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Files to inspect")+`</span></h2>`, icon("flame")))
	sb.WriteString(`<p class="section-desc">` + r.ui("Files are ordered by their most serious finding. Repeated references to one code location count once.") + `</p>`)
	fmt.Fprintf(sb, `<details><summary>`+r.ui("Priority calculation")+`</summary><p>`+r.ui("Mean signal strength across files: %.0f%%. Used for sorting. Media structure has its own score.")+`</p></details>`, view.Report.RiskSummary.Confidence*100)
	// Keep the compact file cards visible while allowing the detailed
	// "Основания для проверки файла" chains to be opened or closed together.
	sb.WriteString(fmt.Sprintf(`<div class="hotspots-toolbar"><button type="button" class="filter-btn hotspot-evidence-toggle" id="hotspot-evidence-toggle" aria-expanded="false">%s</button></div>`, r.ui("Show all review reasons")))

	sb.WriteString(`<div class="hotspots-list">`)

	// Context-only files (no matches at all) used to flood the list with
	// identical "Matches: 0" cards; keep them available under a spoiler.
	var contextOnly []HotspotView
	// Display ranks are assigned in render order (visible files first,
	// spoiler after) so numbering is sequential on screen; the builder's
	// score-order Rank would put spoiler files above the visible ones.
	displayRank := 0
	writeHotspot := func(hs HotspotView) {
		displayRank++
		riskCls := strings.ToLower(hs.Risk.String())
		anchor := ""
		if hs.EvidenceNodeID != "" {
			anchor = fmt.Sprintf(` data-evidence-node="%s"`, html.EscapeString(hs.EvidenceNodeID))
		}
		sb.WriteString(fmt.Sprintf(`<div class="hotspot-card risk-border-%s"%s>`, riskCls, anchor))

		// Header
		sb.WriteString(`<div class="hotspot-header">`)
		sb.WriteString(fmt.Sprintf(`<span class="hotspot-rank">#%d</span>`, displayRank))
		sb.WriteString(fmt.Sprintf(`<span class="hotspot-file" title="%s">%s</span>`,
			html.EscapeString(hs.Path), html.EscapeString(hs.FileName)))
		if hs.ABIVariants != "" {
			fmt.Fprintf(sb, "<span class=\"hotspot-abi\">%s</span>", html.EscapeString(hs.ABIVariants))
		}
		sb.WriteString(fmt.Sprintf(`<span class="hotspot-score" title="`+r.ui("File priority")+`">%.1f</span>`, hs.Score))
		sb.WriteString(`</div>`)

		// Score Bar
		sb.WriteString(`<div class="hotspot-bar">`)
		sb.WriteString(fmt.Sprintf(`<div class="hotspot-bar-fill risk-bg-%s" style="width:%s"></div>`,
			riskCls, hs.ScoreBar))
		sb.WriteString(`</div>`)

		// Meta
		sb.WriteString(`<div class="hotspot-meta">`)
		sb.WriteString(fmt.Sprintf(`<span>%s %s</span>`, iconForRisk(hs.Risk), r.mdOpts.Language.findingSeverityLabel(hs.Risk.String())))
		sb.WriteString(fmt.Sprintf(`<span>%s %s</span>`, iconForCategoryName(hs.Category), html.EscapeString(r.mdOpts.Language.reportLabel(hs.Category))))
		sb.WriteString(fmt.Sprintf(`<span>`+r.ui("Matches: %d")+`</span>`, hs.MatchCount))
		if hs.CriticalCount > 0 {
			sb.WriteString(fmt.Sprintf(`<span class="critical-count">`+r.ui("Priority matches: %d")+`</span>`, hs.CriticalCount))
		}
		sb.WriteString(`</div>`)

		// The reasoning chain already opens with the trigger and its full source text.
		if hs.Reasons != "" && len(hs.ReasoningChain) == 0 {
			sb.WriteString(fmt.Sprintf(`<div class="hotspot-reasons">%s</div>`, sanitizeHTMLEmoji(html.EscapeString(hs.Reasons))))
		}

		if hs.EvidenceNodeID != "" {
			sb.WriteString(fmt.Sprintf(`<div class="evidence-link-bar"><a href="#evidence-%s" class="evidence-node-btn">%s <span>`+r.ui("Open source")+`</span></a></div>`, html.EscapeString(hs.EvidenceNodeID), icon("network")))
		}

		// Reasoning chain — AI-style "why the engine thought so" (hotspots only)
		if len(hs.ReasoningChain) > 0 {
			sb.WriteString(`<details class="hotspot-chain"><summary>` + icon("bulb") + ` ` + r.ui("Evidence") + ` <span class="chain-hint">` + r.ui("for file inspection") + `</span></summary>`)
			sb.WriteString(`<ol class="chain">`)
			for _, st := range hs.ReasoningChain {
				sb.WriteString(fmt.Sprintf(`<li class="chain-step chain-%s">`, st.Kind))
				sb.WriteString(fmt.Sprintf(`<span class="chain-title">%s</span>`, html.EscapeString(st.Title)))
				if st.Tag != "" {
					sb.WriteString(fmt.Sprintf(`<span class="chain-tag chain-tag-%s">%s</span>`, st.Kind, html.EscapeString(r.mdOpts.Language.reportLabel(st.Tag))))
				}
				sb.WriteString(fmt.Sprintf(`<span class="chain-detail">%s</span>`, sanitizeHTMLEmoji(html.EscapeString(st.Detail))))
				sb.WriteString(`</li>`)
			}
			sb.WriteString(`</ol></details>`)
		}

		sb.WriteString(`</div>`)
	}

	for _, hs := range view.Report.Hotspots {
		if hs.MatchCount == 0 && hs.CriticalCount == 0 {
			contextOnly = append(contextOnly, hs)
			continue
		}
		writeHotspot(hs)
	}
	if len(contextOnly) > 0 {
		fmt.Fprintf(sb, `<details class="hotspots-context"><summary>%s (%d)</summary><div class="hotspots-list">`, r.ui("Context files with no matches"), len(contextOnly))
		for _, hs := range contextOnly {
			writeHotspot(hs)
		}
		sb.WriteString(`</div></details>`)
	}

	sb.WriteString(`</div></section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Matches Table (enhanced with context column #1, context filter #6, tooltips #7)
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildMatchesSection(sb htmlWriter, view HTMLReportView) {
	sb.WriteString(`<section class="section" id="matches"><details class="matches-disclosure">`)
	fmt.Fprintf(sb, `<summary><h2 class="section-title">%s <span>%s</span></h2></summary>`, icon("list-details"), r.ui("All matches"))

	// Enhanced Filters (#6)
	if r.htmlOpts.EnableFilters {
		sb.WriteString(`<div class="filters-bar">`)

		sb.WriteString(`<div class="filter-group">`)
		sb.WriteString(`<input type="search" id="filter-search" class="filter-input" placeholder="` + r.ui("Search files or patterns") + `">`)
		sb.WriteString(`</div>`)

		sb.WriteString(`<div class="filter-group">`)
		sb.WriteString(`<select id="filter-group" class="filter-select">`)
		sb.WriteString(`<option value="">` + r.ui("All groups") + `</option>`)
		for _, g := range view.Report.Detections.Groups {
			if g.Count > 0 {
				sb.WriteString(fmt.Sprintf(`<option value="%s">%s (%d)</option>`,
					html.EscapeString(strings.ToLower(g.Group)), html.EscapeString(r.mdOpts.Language.reportLabel(g.Title)), g.Count))
			}
		}
		sb.WriteString(`</select></div>`)

		sb.WriteString(`<div class="filter-group">`)
		sb.WriteString(`<select id="filter-category" class="filter-select">`)
		sb.WriteString(`<option value="">` + r.ui("All categories") + `</option>`)
		for _, cat := range uniqueMatchCategories(view.Matches) {
			sb.WriteString(fmt.Sprintf(`<option value="%s">%s</option>`,
				html.EscapeString(strings.ToLower(cat)), html.EscapeString(r.mdOpts.Language.reportLabel(cat))))
		}
		sb.WriteString(`</select></div>`)

		sb.WriteString(`<div class="filter-group">`)
		sb.WriteString(`<select id="filter-severity" class="filter-select">`)
		sb.WriteString(`<option value="">` + r.ui("Any priority") + `</option>`)
		sb.WriteString(`<option value="critical">` + r.ui("Priority only") + `</option>`)
		sb.WriteString(`<option value="normal">` + r.ui("Unflagged") + `</option>`)
		sb.WriteString(`</select></div>`)

		// NEW: Context filter (#6 enhanced)
		sb.WriteString(`<div class="filter-group">`)
		sb.WriteString(`<select id="filter-context" class="filter-select">`)
		sb.WriteString(`<option value="">` + r.ui("All sources") + `</option>`)
		sb.WriteString(`<option value="code">` + r.ui("Code") + `</option>`)
		sb.WriteString(`<option value="resource">` + r.ui("Resource") + `</option>`)
		sb.WriteString(`<option value="manifest">` + r.ui("Manifest") + `</option>`)
		sb.WriteString(`<option value="asset">` + r.ui("Asset file") + `</option>`)
		sb.WriteString(`</select></div>`)

		sb.WriteString(`<div class="filter-group">`)
		sb.WriteString(fmt.Sprintf(`<button id="filter-reset" class="filter-btn"><span class="btn-icon">%s</span><span class="btn-label">`+r.ui("Reset")+`</span></button>`, icon("refresh")))
		sb.WriteString(`</div>`)

		// Show Hidden / Noise checkbox toggle
		sb.WriteString(`<div class="filter-group filter-checkbox-group">`)
		sb.WriteString(`<label class="filter-checkbox-label">`)
		sb.WriteString(`<input type="checkbox" id="filter-show-hidden" class="filter-checkbox">`)
		sb.WriteString(`<span>` + r.ui("Show hidden matches") + `</span>`)
		sb.WriteString(`</label>`)
		sb.WriteString(`</div>`)

		// ML Feedback button
		sb.WriteString(`<div class="filter-group">`)
		sb.WriteString(fmt.Sprintf(`<button id="feedback-dashboard-btn" class="filter-btn feedback-dashboard-btn" title="`+r.ui("Match annotations")+`"><span class="btn-icon">%s</span><span class="btn-label">`+r.ui("Annotations")+`</span></button>`, icon("database")))
		sb.WriteString(`</div>`)

		sb.WriteString(`<div class="filter-stats">`)
		sb.WriteString(`<span id="match-counter">0 / 0</span>`)
		sb.WriteString(`</div>`)

		sb.WriteString(`</div>`) // filters-bar
	}

	// Table with new Context column
	sb.WriteString(`<div class="table-container">`)
	sb.WriteString(`<table class="matches-table" id="matches-table">`)
	sb.WriteString(`<thead><tr>`)
	sb.WriteString(`<th class="th-sortable" data-sort="category">` + r.ui("Category") + `<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:inline-block;vertical-align:-1px;margin-left:3px"><polyline points="7 3 7 21"/><polyline points="4 6 7 3 10 6"/><polyline points="17 21 17 3"/><polyline points="14 18 17 21 20 18"/></svg></th>`)
	sb.WriteString(`<th class="th-sortable" data-sort="pattern">` + r.ui("Pattern") + `<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:inline-block;vertical-align:-1px;margin-left:3px"><polyline points="7 3 7 21"/><polyline points="4 6 7 3 10 6"/><polyline points="17 21 17 3"/><polyline points="14 18 17 21 20 18"/></svg></th>`)
	sb.WriteString(`<th>` + r.ui("Source") + `</th>`)
	sb.WriteString(`<th class="th-sortable" data-sort="file">` + r.ui("File") + `<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:inline-block;vertical-align:-1px;margin-left:3px"><polyline points="7 3 7 21"/><polyline points="4 6 7 3 10 6"/><polyline points="17 21 17 3"/><polyline points="14 18 17 21 20 18"/></svg></th>`)
	sb.WriteString(`<th class="th-sortable" data-sort="line">` + r.ui("Line") + `<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:inline-block;vertical-align:-1px;margin-left:3px"><polyline points="7 3 7 21"/><polyline points="4 6 7 3 10 6"/><polyline points="17 21 17 3"/><polyline points="14 18 17 21 20 18"/></svg></th>`)
	sb.WriteString(`<th>` + r.ui("Priority") + `</th>`)
	sb.WriteString(`<th>` + r.ui("Fragment") + `</th>`)
	sb.WriteString(`<th>` + r.ui("Action") + `</th>`)
	sb.WriteString(`</tr></thead>`)
	sb.WriteString(`<tbody id="matches-body">`)

	for _, m := range view.Matches {
		sevClass := ifStr(m.Critical, "sev-critical", "sev-normal")
		sevLabel := ifStr(m.Critical, r.mdOpts.Language.pick("Priority", "Приоритетное"), r.ui("Standard"))

		fileCtx := inferFileContext(m.File)
		ctxIcon, ctxLabel, ctxClass := r.contextDisplay(fileCtx)

		sb.WriteString(fmt.Sprintf(`<tr class="match-row" 
  data-id="%s"
  data-category="%s" 
  data-group="%s"
  data-file="%s" 
  data-pattern="%s"
  data-pattern-raw="%s"
  data-critical="%s"
  data-context="%s"
  data-sdk="%s"
  data-line="%d">`,
			html.EscapeString(m.MatchID),
			html.EscapeString(strings.ToLower(m.Category)),
			html.EscapeString(strings.ToLower(m.Group)),
			html.EscapeString(strings.ToLower(m.File)),
			html.EscapeString(strings.ToLower(m.Pattern)),
			html.EscapeString(m.Pattern),
			ifStr(m.Critical, "1", "0"),
			html.EscapeString(fileCtx),
			ifStr(m.SDK, "1", "0"),
			m.Line))

		// Category
		sb.WriteString(fmt.Sprintf(`<td><span class="cat-badge">%s %s</span></td>`,
			iconForCategoryName(m.Category), html.EscapeString(r.mdOpts.Language.reportLabel(m.Category))))

		// Pattern with tooltip (#7)
		sb.WriteString(fmt.Sprintf(`<td class="mono cell-pattern" title="%s">`,
			html.EscapeString(m.Pattern)))
		sb.WriteString(fmt.Sprintf(`<span class="has-tooltip" data-explanation="%s">%s</span>`,
			html.EscapeString(r.getPatternExplanation(m.Category, m.Pattern)),
			html.EscapeString(truncate(m.Pattern, 50))))
		if m.SDK {
			sb.WriteString(` <span class="ctx-badge ctx-sdk">SDK</span>`)
		}
		sb.WriteString(`</td>`)

		// Context badge (#1)
		sb.WriteString(fmt.Sprintf(`<td><span class="ctx-badge %s">%s %s</span></td>`,
			ctxClass, ctxIcon, ctxLabel))

		// File
		sb.WriteString(fmt.Sprintf(`<td class="mono cell-file" title="%s">%s</td>`,
			html.EscapeString(m.File), html.EscapeString(truncate(m.File, 40))))

		// Line
		sb.WriteString(fmt.Sprintf(`<td class="cell-line">%d</td>`, m.Line))

		// Severity
		sb.WriteString(fmt.Sprintf(`<td><span class="pill %s">%s</span></td>`, sevClass, sevLabel))

		// Preview
		sb.WriteString(fmt.Sprintf(`<td class="mono cell-preview">%s
			<div class="row-note-container" id="note-container-%s" hidden>
				<input type="text" class="row-note-input" id="note-input-%s" data-id="%s" placeholder="`+r.ui("Match note")+`">
			</div>
		</td>`,
			html.EscapeString(buildSnippetPreview(m, r.htmlOpts.DefaultSnippetLines)),
			html.EscapeString(m.MatchID), html.EscapeString(m.MatchID), html.EscapeString(m.MatchID)))

		// Action
		sb.WriteString(fmt.Sprintf(`<td>
			<div class="action-btn-group">
				<button class="btn-context" data-id="%s" title="`+r.ui("View code")+`"><span class="btn-icon">%s</span><span class="btn-label">`+r.ui("Open")+`</span></button>
				<button class="btn-feedback btn-relevant" data-id="%s" data-pattern="%s" title="`+r.ui("Confirm match")+`">%s</button>
				<button class="btn-feedback btn-decent" data-id="%s" data-pattern="%s" title="`+r.ui("Mark neutral")+`">%s</button>
				<button class="btn-feedback btn-noise" data-id="%s" data-pattern="%s" title="`+r.ui("Mark as false positive")+`">%s</button>
				<button class="btn-feedback btn-note" data-id="%s" title="`+r.ui("Add note")+`">%s</button>
			</div>
		</td>`,
			html.EscapeString(m.MatchID), icon("file-text"),
			html.EscapeString(m.MatchID), html.EscapeString(m.Pattern), icon("check-circle-feedback"),
			html.EscapeString(m.MatchID), html.EscapeString(m.Pattern), icon("neutral-circle-feedback"),
			html.EscapeString(m.MatchID), html.EscapeString(m.Pattern), icon("x-circle-feedback"),
			html.EscapeString(m.MatchID), icon("edit-feedback")))

		sb.WriteString(`</tr>`)
	}

	sb.WriteString(`</tbody></table></div>`)

	// NEW: Dynamic CLI command generator console at the bottom of matches section
	sb.WriteString(`<div class="feedback-console-container" id="feedback-console" style="margin-top: 24px; padding: 20px; background: var(--bg-secondary); border: 1px solid var(--border-default); border-radius: var(--radius-lg);">`)
	sb.WriteString(`  <div class="console-header" style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; flex-wrap: wrap; gap: 12px;">`)
	sb.WriteString(fmt.Sprintf(`    <h4 style="margin: 0; font-size: 15px; font-weight: 600; color: var(--text-primary); display: flex; align-items: center; gap: 8px;">%s<span>`+r.ui("Annotation import commands")+`</span></h4>`, icon("terminal")))
	sb.WriteString(`    <div class="console-actions" style="display: flex; gap: 10px;">`)
	sb.WriteString(fmt.Sprintf(`      <button class="filter-btn" id="copy-console-btn" onclick="copyConsoleCommands()" style="display: flex; align-items: center; gap: 6px;" title="Copy all generated commands to clipboard">%s<span class="btn-label">`+r.ui("Copy all")+`</span></button>`, icon("clipboard")))
	sb.WriteString(fmt.Sprintf(`      <button class="filter-btn" id="download-console-btn" onclick="downloadConsoleScript()" style="display: flex; align-items: center; gap: 6px;" title="Download commands as a Windows .bat script">%s<span class="btn-label">`+r.ui("Download script")+`</span></button>`, icon("download")))
	sb.WriteString(`    </div>`)
	sb.WriteString(`  </div>`)
	sb.WriteString(`  <div class="console-body">`)
	sb.WriteString(`    <pre id="console-output" style="margin: 0; padding: 16px; background: var(--bg-tertiary); color: var(--text-secondary); border: 1px solid var(--border-default); border-radius: var(--radius-md); font-family: var(--font-mono); font-size: 13px; line-height: 1.5; max-height: 250px; overflow-y: auto; white-space: pre-wrap; word-break: break-all;">` + r.ui("Annotate a match or add a note in the table to see its import command.") + `</pre>`)
	sb.WriteString(`  </div>`)
	sb.WriteString(`</div>`)

	sb.WriteString(`</details></section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Piracy Section (preserved)
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildPiracySection(sb htmlWriter, view HTMLReportView) {
	piracy := view.Report.Detections.Piracy
	if piracy.Count == 0 {
		return
	}

	sb.WriteString(`<section class="section" id="piracy">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Piracy indicators")+`</span></h2>`, icon("skull")))

	// Summary
	riskCls := strings.ToLower(piracy.Risk)
	sb.WriteString(fmt.Sprintf(`<div class="piracy-summary risk-border-%s">`, riskCls))
	sb.WriteString(fmt.Sprintf(`<div class="piracy-stat"><span class="big">%d</span> `+r.ui("findings")+`</div>`, piracy.Count))
	sb.WriteString(fmt.Sprintf(`<div class="piracy-stat">`+r.ui("Confidence")+` <strong>%.0f%%</strong></div>`, piracy.Confidence*100))
	sb.WriteString(fmt.Sprintf(`<div class="piracy-stat">`+r.ui("Risk")+` <strong class="risk-%s">%s</strong></div>`,
		riskCls, strings.ToUpper(piracy.Risk)))
	sb.WriteString(`</div>`)

	// Sites
	if len(piracy.Sites) > 0 {
		sb.WriteString(`<div class="piracy-sites">`)
		sb.WriteString(fmt.Sprintf(`<h4><span class="header-icon">%s</span><span>`+r.ui("Distribution sites")+`</span></h4>`, icon("world")))
		sb.WriteString(`<div class="site-tags">`)
		for _, site := range piracy.Sites {
			sb.WriteString(fmt.Sprintf(`<span class="site-tag">%s</span>`, html.EscapeString(site)))
		}
		sb.WriteString(`</div></div>`)
	}

	// Findings - aggregated by pattern instead of one row per class.
	// A repack marker like "androeed.ru" sits once in the DEX string pool
	// but used to be reported for every class in classes.dex, producing
	// hundreds of duplicate rows. Group into one card per unique
	// (type, source, pattern) with match/file counts, an explanation of
	// WHY it is flagged, and a collapsible location list.
	if len(piracy.Findings) > 0 {
		type piracyGroup struct {
			Typ, Source, Pattern, Description string
			Count                             int
			Files                             map[string]bool
			Locations                         []string
		}
		const maxLocationsPerGroup = 200
		var order []string
		groups := make(map[string]*piracyGroup)
		for _, f := range piracy.Findings {
			key := f.Type + "\x00" + f.Source + "\x00" + f.Pattern
			g, ok := groups[key]
			if !ok {
				g = &piracyGroup{Typ: f.Type, Source: f.Source, Pattern: f.Pattern, Description: f.Description, Files: make(map[string]bool)}
				groups[key] = g
				order = append(order, key)
			}
			g.Count++
			g.Files[f.File] = true
			if len(g.Locations) < maxLocationsPerGroup {
				g.Locations = append(g.Locations, fmt.Sprintf("%s : line %d", f.File, f.Line))
			}
		}
		sort.SliceStable(order, func(i, j int) bool {
			return groups[order[i]].Count > groups[order[j]].Count
		})

		sb.WriteString(`<details class="piracy-findings" open>`)
		sb.WriteString(fmt.Sprintf(`<summary><span class="summary-icon">%s</span><span>`+r.ui("Details (matches: %d, unique indicators: %d)")+`</span></summary>`, icon("list-details"), len(piracy.Findings), len(order)))

		for _, key := range order {
			g := groups[key]
			sb.WriteString(`<div class="watermark-card" style="background: rgba(30, 41, 59, 0.7); border: 1px solid rgba(139, 92, 246, 0.3); border-radius: 12px; padding: 16px; margin: 12px 0;">`)
			sb.WriteString(fmt.Sprintf(`<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;"><div><span style="background:#8b5cf6; color:#fff; padding:2px 8px; border-radius:4px; font-size:12px; font-weight:bold;">%s / %s</span> <strong style="font-size:16px; margin-left:8px; color:#f1f5f9;" class="mono">%s</strong></div><span style="color:#94a3b8; font-size:13px;">`+r.ui("Matches: %d, files: %d")+`</span></div>`,
				html.EscapeString(g.Typ), html.EscapeString(g.Source), html.EscapeString(truncate(g.Pattern, 60)), g.Count, len(g.Files)))

			explain := fmt.Sprintf("Why flagged: the string %q is a known piracy/repack marker found inside the app.", truncate(g.Pattern, 60))
			if g.Typ == "crack" && strings.TrimSpace(g.Description) != "" {
				// Crack findings are behavior descriptions, not marker
				// strings; quoting the pattern would print a file path.
				explain = fmt.Sprintf("Why flagged: %s.", strings.TrimSuffix(strings.TrimSpace(g.Description), "."))
			}
			if g.Count >= 50 {
				explain += fmt.Sprintf(" It appears once in the app's string pool but is referenced from %d locations, so treat it as ONE repack marker - not %d independent findings.", g.Count, g.Count)
			}
			sb.WriteString(fmt.Sprintf(`<div style="margin-top:8px; color:#94a3b8; font-size:13px;">%s</div>`, html.EscapeString(explain)))

			sb.WriteString(`<details style="margin-top:10px;">`)
			sb.WriteString(fmt.Sprintf(`<summary style="cursor:pointer; color:#a5b4fc;">`+r.ui("Show location (%d)")+`</summary>`, g.Count))
			sb.WriteString(`<div style="margin-top:10px; background:#0f172a; padding:12px; border-radius:8px; max-height:250px; overflow-y:auto; font-family:monospace; font-size:12px;">`)
			for _, loc := range g.Locations {
				sb.WriteString(fmt.Sprintf(`<div style="padding:3px 0; border-bottom:1px solid #1e293b; color:#cbd5e1;">%s</div>`, html.EscapeString(loc)))
			}
			if g.Count > len(g.Locations) {
				sb.WriteString(fmt.Sprintf(`<div style="padding:3px 0; color:#64748b;">`+r.ui("more %d")+`</div>`, g.Count-len(g.Locations)))
			}
			sb.WriteString(`</div></details>`)
			sb.WriteString(`</div>`)
		}
		sb.WriteString(`</details>`)
	}

	sb.WriteString(`</section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// NEW SECTION #11: Confidence / Severity Distribution Chart
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildConfidenceChart(sb htmlWriter, view HTMLReportView) {
	if view.Report.Stats.PatternMatches == 0 && view.Report.Stats.PriorityFindings == 0 {
		return
	}

	// Use the same ABI grouping and source-site flags as the overview.
	totalMatches := view.Report.Stats.PatternMatches
	criticalCount := view.Report.Stats.PatternFlags
	normalCount := totalMatches - criticalCount
	critPct := 0
	if totalMatches > 0 {
		critPct = criticalCount * 100 / totalMatches
	}
	normalPct := 0
	if totalMatches > 0 {
		normalPct = 100 - critPct
	}

	sb.WriteString(`<section class="section" id="confidence-chart">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Match priority")+`</span></h2>`, icon("trending-down")))
	sb.WriteString(`<p class="section-desc">` + r.ui("Pattern flags mark raw rule signals and exact finding locations. High and critical findings also include findings from APK signing and other metadata.") + `</p>`)

	sb.WriteString(`<div class="conf-chart-container">`)

	// Severity bars
	sb.WriteString(`<div class="conf-bars">`)

	// Critical bar
	barCritPct := critPct
	if barCritPct < 3 && criticalCount > 0 {
		barCritPct = 3 // minimum visible width
	}
	sb.WriteString(`<div class="conf-bar-group">`)
	sb.WriteString(fmt.Sprintf(`<div class="conf-bar-label"><span class="label-icon">%s</span><span>`+r.ui("Flagged pattern matches")+`</span></div>`, icon("alert-triangle")))
	sb.WriteString(`<div class="conf-bar-track">`)
	sb.WriteString(fmt.Sprintf(`<div class="conf-bar-fill conf-bar-critical" style="width:%d%%">`, barCritPct))
	sb.WriteString(fmt.Sprintf(`<span class="conf-bar-value">%d</span>`, criticalCount))
	sb.WriteString(`</div></div></div>`)

	// Normal bar
	sb.WriteString(`<div class="conf-bar-group">`)
	sb.WriteString(fmt.Sprintf(`<div class="conf-bar-label"><span class="label-icon">%s</span><span>`+r.ui("Unflagged")+`</span></div>`, icon("circle")))
	sb.WriteString(`<div class="conf-bar-track">`)
	sb.WriteString(fmt.Sprintf(`<div class="conf-bar-fill conf-bar-normal" style="width:%d%%">`, normalPct))
	sb.WriteString(fmt.Sprintf(`<span class="conf-bar-value">%d</span>`, normalCount))
	sb.WriteString(`</div></div></div>`)

	sb.WriteString(`</div>`) // conf-bars

	// Summary stats + category distribution
	sb.WriteString(`<div class="conf-summary">`)
	sb.WriteString(fmt.Sprintf(`<div class="conf-stat">
  <span class="conf-stat-value">%d</span>
  <span class="conf-stat-label">`+r.ui("Matches")+`</span>
</div>`, totalMatches))
	sb.WriteString(fmt.Sprintf(`<div class="conf-stat">
  <span class="conf-stat-value">%d%%</span>
  <span class="conf-stat-label">`+r.ui("Flagged share of pattern matches")+`</span>
</div>`, critPct))
	if len(r.result.Findings) > 0 {
		fmt.Fprintf(sb, `<div class="conf-stat"><span class="conf-stat-value">%d</span><span class="conf-stat-label">%s</span></div>`,
			view.Report.Stats.PriorityFindings, r.ui("High and critical findings"))
	}

	// Category distribution mini chart
	catCounts := make(map[string]int)
	for _, m := range view.Matches {
		catCounts[m.Category]++
	}
	type catEntry struct {
		name  string
		count int
	}
	cats := make([]catEntry, 0, len(catCounts))
	for name, count := range catCounts {
		cats = append(cats, catEntry{name, count})
	}
	sort.Slice(cats, func(i, j int) bool { return cats[i].count > cats[j].count })

	sb.WriteString(`<div class="conf-categories">`)
	sb.WriteString(`<div class="conf-cat-title">` + r.ui("By category") + `</div>`)
	maxCatCount := 1
	if len(cats) > 0 {
		maxCatCount = cats[0].count
	}
	limit := minInt(len(cats), 8)
	for i := 0; i < limit; i++ {
		pct := cats[i].count * 100 / maxCatCount
		sb.WriteString(fmt.Sprintf(`<div class="conf-cat-row">
  <span class="conf-cat-name">%s</span>
  <div class="conf-cat-bar"><div class="conf-cat-fill" style="width:%d%%"></div></div>
  <span class="conf-cat-count">%d</span>
</div>`, html.EscapeString(r.mdOpts.Language.reportLabel(cats[i].name)), pct, cats[i].count))
	}
	sb.WriteString(`</div>`) // conf-categories

	sb.WriteString(`</div>`) // conf-summary
	sb.WriteString(`</div>`) // conf-chart-container
	sb.WriteString(`</section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// NCER Causal Reconciliation Section
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildNcerSection(sb htmlWriter, view HTMLReportView) {
	ncer := view.Report.NcerResult
	if ncer == nil {
		return
	}

	sb.WriteString(`<section class="section" id="ncer-reconcile">`)
	sb.WriteString(fmt.Sprintf(`<h2 class="section-title">%s <span>`+r.ui("Event reconciliation NCER")+`</span></h2>`, icon("network")))
	sb.WriteString(`<div class="card">`)
	sb.WriteString(fmt.Sprintf(`<p><strong>Causal Discrepancy Score (d_Causal):</strong> %.4f</p>`, ncer.DCausal))
	sb.WriteString(fmt.Sprintf(`<p><strong>Coverage Quality:</strong> %.4f</p>`, ncer.CoverageQuality))
	sb.WriteString(fmt.Sprintf(`<p><strong>Authority Discrepancy (d_Authority):</strong> %.4f</p>`, ncer.DAuthority))
	sb.WriteString(fmt.Sprintf(`<p><strong>Information Discrepancy (d_Information):</strong> %.4f</p>`, ncer.DInformation))
	sb.WriteString(fmt.Sprintf(`<p><strong>Capability Discrepancy (d_Capability):</strong> %.4f</p>`, ncer.DCapability))
	sb.WriteString(fmt.Sprintf(`<p><strong>Consequence Discrepancy (d_Consequence):</strong> %.4f</p>`, ncer.DConsequence))
	sb.WriteString(fmt.Sprintf(`<p><strong>Novelty Discrepancy (d_Novelty):</strong> %.4f</p>`, ncer.DNovelty))
	sb.WriteString(`<ul>`)
	sb.WriteString(fmt.Sprintf(`<li>Bound Pairs: %d</li>`, ncer.BoundCount))
	sb.WriteString(fmt.Sprintf(`<li>Unbound Responses: %d</li>`, ncer.UnboundCount))
	sb.WriteString(fmt.Sprintf(`<li>Orphan Requests: %d</li>`, ncer.OrphanCount))
	sb.WriteString(fmt.Sprintf(`<li>Total Events: %d</li>`, ncer.TotalEvents))
	sb.WriteString(`</ul>`)
	sb.WriteString(`</div>`)

	statusStr := "❌ Unverified"
	if ncer.EvidenceVerified {
		statusStr = "✅ Verified"
	}
	sb.WriteString(`<div class="card" style="margin-top: 16px;" id="ncer-evidence">`)
	sb.WriteString(`<h3>` + r.ui("Evidence") + `</h3>`)
	sb.WriteString(fmt.Sprintf(`<p><strong>Verification Status:</strong> %s</p>`, statusStr))
	sb.WriteString(fmt.Sprintf(`<p><strong>Evidence Count:</strong> %d</p>`, ncer.EvidenceCount))
	if len(ncer.EvidenceRefs) > 0 {
		sb.WriteString(`<p><strong>Evidence Hashes:</strong></p>`)
		sb.WriteString(`<ul>`)
		for _, ref := range ncer.EvidenceRefs {
			// EvidenceRefs can originate from capture data; without escaping
			// a crafted ref becomes stored XSS in the report.
			sb.WriteString(fmt.Sprintf(`<li><code>%s</code></li>`, html.EscapeString(ref)))
		}
		sb.WriteString(`</ul>`)
	}
	sb.WriteString(`</div>`)
	sb.WriteString(`</section>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Context Data (hidden templates for modal, enhanced with #1 context info)
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildContextData(sb htmlWriter, view HTMLReportView) {
	sb.WriteString(`<div class="contexts-data" hidden>`)

	for _, m := range view.Matches {
		sb.WriteString(fmt.Sprintf(`<template id="ctx-%s">`, html.EscapeString(m.MatchID)))

		// Context Header
		sb.WriteString(`<div class="ctx-header">`)
		sb.WriteString(fmt.Sprintf(`<div class="ctx-title">%s %s</div>`,
			iconForCategoryName(m.Category), html.EscapeString(r.mdOpts.Language.reportLabel(m.Category))))
		sb.WriteString(fmt.Sprintf(`<div class="ctx-meta">%s : %d</div>`,
			html.EscapeString(m.File), m.Line))
		sb.WriteString(fmt.Sprintf(`<div class="ctx-pattern mono">`+r.ui("Pattern: %s")+`</div>`,
			html.EscapeString(m.Pattern)))

		// NEW: Context info in modal (#1 + #7)
		fileCtx := inferFileContext(m.File)
		ctxIcon, ctxLabel, ctxClass := r.contextDisplay(fileCtx)
		sb.WriteString(fmt.Sprintf(`<div class="ctx-context-info">
  <span class="ctx-badge %s">%s %s</span>
  <span class="ctx-explanation">%s</span>
</div>`, ctxClass, ctxIcon, ctxLabel,
			html.EscapeString(r.getPatternExplanation(m.Category, m.Pattern))))

		sb.WriteString(`</div>`)

		// Code Block
		sb.WriteString(`<div class="ctx-code">`)
		sb.WriteString(`<div class="code-toolbar">`)
		sb.WriteString(fmt.Sprintf(`<button class="code-btn" onclick="copyCode('%s')"><span class="btn-icon">%s</span><span class="btn-label">`+r.ui("Copy")+`</span></button>`,
			html.EscapeString(m.MatchID), icon("clipboard")))
		sb.WriteString(fmt.Sprintf(`<span class="code-info">`+r.ui("Lines %d–%d")+`</span>`,
			firstLineNum(m.SnippetBefore, m.SnippetMatch.Number),
			lastLineNum(m.SnippetAfter, m.SnippetMatch.Number)))
		sb.WriteString(`</div>`)

		sb.WriteString(`<pre class="code-block">`)
		renderCodeLinesEnhanced(sb, m.SnippetBefore, false)
		renderCodeLinesEnhanced(sb, []CodeLine{m.SnippetMatch}, true)
		renderCodeLinesEnhanced(sb, m.SnippetAfter, false)
		sb.WriteString(`</pre></div>`)

		sb.WriteString(`</template>`)
	}

	sb.WriteString(`</div>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Footer
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildFooter(sb htmlWriter, view HTMLReportView) {
	sb.WriteString(`<footer class="footer">`)
	sb.WriteString(`<div class="footer-content">`)
	footerName := "APK Analyzer · version %s"
	if view.Report.Meta.BinaryTarget {
		footerName = "Mega Analyzer · version %s"
	}
	sb.WriteString(fmt.Sprintf(`<span>`+r.ui(footerName)+`</span>`,
		html.EscapeString(view.Report.Meta.EngineVersion)))
	sb.WriteString(`<span>•</span>`)
	sb.WriteString(fmt.Sprintf(`<span>%s</span>`, html.EscapeString(view.Report.Meta.Timestamp)))
	sb.WriteString(`<span>•</span>`)
	sb.WriteString(fmt.Sprintf(`<span>`+r.ui("Scan duration · %s")+`</span>`, html.EscapeString(view.Report.Meta.Duration)))
	sb.WriteString(`</div></footer>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Modals
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildModal(sb htmlWriter) {
	sb.WriteString(`<div id="modal" class="modal" role="dialog" aria-modal="true" aria-hidden="true">`)
	sb.WriteString(`<div class="modal-backdrop"></div>`)
	sb.WriteString(`<div class="modal-container">`)
	sb.WriteString(`<div class="modal-header">`)
	sb.WriteString(`<h3 class="modal-title">` + r.ui("Code excerpt") + `</h3>`)
	sb.WriteString(`<button id="modal-close" class="modal-close" aria-label="` + r.ui("Close") + `"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>`)
	sb.WriteString(`</div>`)
	sb.WriteString(`<div id="modal-body" class="modal-body"></div>`)
	sb.WriteString(`</div></div>`)
}

// NEW: Export Modal (#10)
func (r *HTMLReporter) buildExportModal(sb htmlWriter) {
	sb.WriteString(`<div id="export-modal" class="modal" role="dialog" aria-modal="true" aria-hidden="true">`)
	sb.WriteString(`<div class="modal-backdrop" onclick="closeExportModal()"></div>`)
	sb.WriteString(`<div class="modal-container" style="max-width:500px">`)
	sb.WriteString(`<div class="modal-header">`)
	sb.WriteString(fmt.Sprintf(`<h3 class="modal-title"><span class="header-icon">%s</span><span>`+r.ui("Export")+`</span></h3>`, icon("download")))
	sb.WriteString(`<button class="modal-close" onclick="closeExportModal()" aria-label="` + r.ui("Close") + `"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>`)
	sb.WriteString(`</div>`)
	sb.WriteString(`<div class="modal-body">`)
	sb.WriteString(`<div class="export-options">`)
	sb.WriteString(`<button class="export-btn" onclick="exportJSON()">`)
	fmt.Fprintf(sb, `  <span class="export-icon">%s</span>`, icon("file-code"))
	sb.WriteString(`  <span class="export-label">JSON</span>
  <span class="export-desc">` + r.ui("Data with code excerpts") + `</span>
</button>`)
	sb.WriteString(`<button class="export-btn" onclick="exportCSV()">`)
	fmt.Fprintf(sb, `  <span class="export-icon">%s</span>`, icon("file-spreadsheet"))
	sb.WriteString(`  <span class="export-label">CSV</span>
  <span class="export-desc">` + r.ui("For spreadsheets") + `</span>
</button>`)
	sb.WriteString(`<button class="export-btn" onclick="exportXML()">`)
	fmt.Fprintf(sb, `  <span class="export-icon">%s</span>`, icon("file-text"))
	sb.WriteString(`  <span class="export-label">XML</span>
  <span class="export-desc">` + r.ui("For data interchange") + `</span>
</button>`)
	sb.WriteString(`</div>`)
	sb.WriteString(`</div></div></div>`)
}

func (r *HTMLReporter) buildFeedbackModal(sb htmlWriter) {
	sb.WriteString(`<div id="feedback-modal" class="modal" role="dialog" aria-modal="true" aria-hidden="true">`)
	sb.WriteString(`<div class="modal-backdrop" onclick="closeFeedbackModal()"></div>`)
	sb.WriteString(`<div class="modal-container" style="max-width:550px">`)
	sb.WriteString(`<div class="modal-header">`)
	sb.WriteString(fmt.Sprintf(`<h3 class="modal-title"><span class="header-icon">%s</span><span>`+r.ui("Match annotations")+`</span></h3>`, icon("database")))
	sb.WriteString(`<button class="modal-close" onclick="closeFeedbackModal()" aria-label="` + r.ui("Close") + `"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>`)
	sb.WriteString(`</div>`)
	sb.WriteString(`<div class="modal-body">`)
	sb.WriteString(`<div class="feedback-stats-container">`)
	sb.WriteString(`<div class="feedback-stat-card"><div class="num" id="feedback-relevant-count">0</div><div class="label">` + r.ui("Confirmed") + `</div></div>`)
	sb.WriteString(`<div class="feedback-stat-card"><div class="num" id="feedback-decent-count">0</div><div class="label">` + r.ui("Neutral") + `</div></div>`)
	sb.WriteString(`<div class="feedback-stat-card"><div class="num" id="feedback-noise-count">0</div><div class="label">` + r.ui("False positive") + `</div></div>`)
	sb.WriteString(`</div>`)
	sb.WriteString(`<div class="feedback-instructions">`)
	sb.WriteString(`<h4>` + r.ui("Import annotations") + `</h4>`)
	sb.WriteString(`<p>` + r.ui("Annotations are stored in this browser. Download the file and import it with the command below.") + `</p>`)
	sb.WriteString(`<pre class="code-instructions">analyzer --feedback-file feedback.json</pre>`)
	sb.WriteString(`</div>`)
	sb.WriteString(`<div class="feedback-actions">`)
	sb.WriteString(`<button id="feedback-download-btn" class="filter-btn feedback-action-btn"><span class="btn-icon">`)
	sb.WriteString(icon("download"))
	sb.WriteString(`</span><span>` + r.ui("Download annotations as JSON") + `</span></button>`)
	sb.WriteString(`</div>`)
	sb.WriteString(`</div></div></div>`)
}

// ═══════════════════════════════════════════════════════════════════════════════
// STYLES & JAVASCRIPT — embedded from web/ (see assets.go)
// ═══════════════════════════════════════════════════════════════════════════════

func (r *HTMLReporter) buildStyles() string {
	return htmlStyles
}

func (r *HTMLReporter) buildJS() string {
	return strings.NewReplacer(
		"__ENABLE_FILTERS__", boolToJS(r.htmlOpts.EnableFilters),
		"__ENABLE_HIGHLIGHT__", boolToJS(r.htmlOpts.EnableCodeHighlight),
	).Replace(htmlJS)
}
