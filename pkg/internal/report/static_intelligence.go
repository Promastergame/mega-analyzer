package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
	"net/url"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/finding"
)

type IOC struct {
	Type         string   `json:"type"`
	Value        string   `json:"value"`
	Stage        string   `json:"stage,omitempty"`
	Role         string   `json:"role,omitempty"`
	Source       string   `json:"source,omitempty"`
	RoleEvidence []string `json:"role_evidence,omitempty"`
}
type StageView struct {
	ID           string                `json:"id"`
	Package      string                `json:"package,omitempty"`
	SHA256       string                `json:"sha256,omitempty"`
	Source       string                `json:"source,omitempty"`
	Parent       string                `json:"parent,omitempty"`
	Recovery     string                `json:"recovery,omitempty"`
	APKSigning   *types.APKSigningInfo `json:"apk_signing,omitempty"`
	Capabilities [5][]string           `json:"capabilities"`
}
type CampaignFingerprint struct {
	Version                 string              `json:"version"`
	SHA256                  string              `json:"sha256"`
	ArtifactSHA256          string              `json:"artifact_sha256,omitempty"`
	Features                []string            `json:"features"`
	ResourceBuilderSHA256   string              `json:"resource_builder_sha256,omitempty"`
	ResourceBuilderFeatures []string            `json:"resource_builder_features,omitempty"`
	LureAssets              []types.AssetDigest `json:"lure_assets,omitempty"`
	Matches                 []string            `json:"matches,omitempty"`
}
type StaticIntelligenceView struct {
	IOCs         []IOC                     `json:"iocs"`
	References   []IOC                     `json:"references,omitempty"`
	Stages       []StageView               `json:"stages"`
	Fingerprint  CampaignFingerprint       `json:"fingerprint"`
	Reachability *types.StaticReachability `json:"reachability,omitempty"`
}

func manifestPackage(text string) string {
	d := xml.NewDecoder(strings.NewReader(text))
	for {
		t, err := d.Token()
		if err != nil {
			return ""
		}
		e, ok := t.(xml.StartElement)
		if !ok || e.Name.Local != "manifest" {
			continue
		}
		for _, a := range e.Attr {
			if a.Name.Local == "package" {
				return a.Value
			}
		}
		return ""
	}
}

func buildStaticIntelligence(r *types.AnalysisResult, hosts []NetworkIndicatorView) StaticIntelligenceView {
	v := StaticIntelligenceView{}
	if r == nil {
		return v
	}
	v.Reachability = r.StaticReachability
	outer := StageView{ID: "outer", Package: r.AppPackage}
	if r.Run != nil {
		outer.SHA256 = r.Run.ArtifactSHA256
		outer.APKSigning = r.Run.APKSigning
	}
	v.Stages = append(v.Stages, outer)
	artifacts := []types.RecoveredArtifact{}
	if r.CodeRecovery != nil {
		artifacts = append(artifacts, r.CodeRecovery.Artifacts...)
	}
	slices.SortFunc(artifacts, func(a, b types.RecoveredArtifact) int {
		if a.Depth != b.Depth {
			return a.Depth - b.Depth
		}
		return strings.Compare(a.Metadata["source_path"], b.Metadata["source_path"])
	})
	owners := map[string]string{}
	stageIndex := map[string]int{"outer": 0}
	byHash := map[string]types.RecoveredArtifact{}
	for _, a := range artifacts {
		byHash[a.SHA256] = a
	}
	for _, a := range artifacts {
		if a.Kind != "apk" {
			continue
		}
		id := "stage-" + fmt.Sprint(len(v.Stages)+1)
		owners[a.SHA256] = id
		stageIndex[id] = len(v.Stages)
		s := StageView{ID: id, SHA256: a.SHA256, Source: a.Metadata["source_path"], Parent: "outer", Recovery: a.Metadata["algorithm"], APKSigning: a.APKSigning}
		for _, path := range sortedReportPaths(r) {
			f := r.Files[path]
			if f != nil && f.XMLData != nil && (path == s.Source+"!/AndroidManifest.xml" || path == "recovered_code/"+a.SHA256+".apk!/AndroidManifest.xml") {
				s.Package = manifestPackage(f.XMLData.ManifestSource)
				if s.Package != "" {
					break
				}
			}
		}
		v.Stages = append(v.Stages, s)
	}
	addRecoveredCodeStages(artifacts, &v.Stages, owners, stageIndex)
	for i := range v.Stages {
		if i == 0 {
			continue
		}
		a := byHash[v.Stages[i].SHA256]
		if id := recoveredStageParent(a, byHash, owners); id != "" {
			v.Stages[i].Parent = id
		}
	}
	type sourceStage struct{ source, id string }
	var sourceStages []sourceStage
	for _, s := range v.Stages[1:] {
		sourceStages = append(sourceStages, sourceStage{normalizePath(s.Source), s.ID})
	}
	for _, a := range artifacts {
		if id := owners[a.SHA256]; id != "" {
			source, _, _ := strings.Cut(a.Metadata["source_path"], "#offset=")
			sourceStages = append(sourceStages, sourceStage{normalizePath(source), id})
		}
	}
	stageFor := func(path string) string {
		path = reportSourcePath(path)
		if f := r.Files[path]; f != nil {
			if id := owners[f.Hash]; id != "" {
				return id
			}
		}
		hashStage, deepestHash := "", -1
		for hash, id := range owners {
			if at := strings.LastIndex(path, hash+"."); hash != "" && at > deepestHash {
				hashStage, deepestHash = id, at
			}
		}
		if hashStage != "" {
			return hashStage
		}
		path = normalizePath(path)
		id, longest := "outer", -1
		for _, s := range sourceStages {
			source := s.source
			if len(source) > longest && source != "" && (path == source || strings.HasPrefix(path, source+"!/") || strings.HasPrefix(path, source+"#")) {
				id, longest = s.id, len(source)
			}
		}
		return id
	}
	seen := map[string]bool{}
	add := func(x IOC) {
		if x.Value == "" {
			return
		}
		key := x.Type + "\x00" + x.Value + "\x00" + x.Stage
		if !seen[key] {
			seen[key] = true
			v.IOCs = append(v.IOCs, x)
		}
	}
	outerRole := "apk"
	if len(r.MachineCodeReports) > 0 && r.AppPackage == "" {
		outerRole = "binary"
		if format := strings.ToLower(r.MachineCodeReports[0].Format); format != "" {
			outerRole = format
		}
	}
	for _, s := range v.Stages {
		role := outerRole
		if s.ID != "outer" {
			role = "apk"
		}
		add(IOC{Type: "sha256", Value: s.SHA256, Stage: s.ID, Role: role, Source: s.Source})
		add(IOC{Type: "android-package", Value: s.Package, Stage: s.ID, Source: s.Source})
		if s.APKSigning != nil {
			source := apkSigningIOCSource(s.APKSigning, s.Source)
			for _, cert := range s.APKSigning.Certificates {
				add(IOC{Type: "certificate-sha256", Value: cert.SHA256, Stage: s.ID, Source: source})
			}
		}
	}
	// Keep the IOC digest list focused on package/container artifacts. The
	// recovered-code inventory already exposes per-DEX hashes; repeating them
	// here creates dozens of low-value rows for a multidex APK.
	// Keep recovered URL calculations attributed to their own source proof.
	// Host aggregates cannot lend transport evidence to every URL on that host,
	// nor hide a concrete calculated path behind an aggregate inventory finding.
	urlRoles := map[string]string{}
	for _, path := range sortedReportPaths(r) {
		file := r.Files[path]
		if file == nil {
			continue
		}
		for _, ref := range file.NetworkReferences {
			if !ref.Recovered {
				continue
			}
			role := networkrefs.DocumentationSourceReferenceRole(ref.URL, path)
			if role == "" {
				if networkrefs.IsLicenseReference(ref.URL, path) {
					continue
				}
				if omit, _ := networkrefs.ReferenceContext(ref.URL, file.IsLibrary && !file.IsAppCode); omit {
					continue
				}
				role = networkrefs.RecoveredReferenceRole(ref)
			}
			endpoint := safeNetworkEndpoint(ref.URL)
			if role == "" || endpoint == "" {
				continue
			}
			prior := urlRoles[endpoint]
			if prior == "" || isNonTransportReferenceRole(prior) && !isNonTransportReferenceRole(role) {
				urlRoles[endpoint] = role
			}
			source := normalizePath(path)
			if ref.Line > 0 {
				source = fmt.Sprintf("%s:%d", source, ref.Line)
			}
			proof := source + " · " + ref.Source + " (static reference; runtime request unverified)"
			row := IOC{Type: "url", Value: endpoint, Stage: stageFor(source), Role: role, Source: source,
				RoleEvidence: append([]string{proof}, ref.RoleEvidence...)}
			if isNonTransportReferenceRole(role) {
				v.References = append(v.References, row)
			} else {
				add(row)
			}
		}
	}
	// A stronger exact-URL witness supersedes a weaker reference to that URL.
	// A different path on the same host retains its independent classification.
	v.References = slices.DeleteFunc(v.References, func(row IOC) bool {
		return row.Type == "url" && !isNonTransportReferenceRole(urlRoles[row.Value])
	})
	for _, h := range hosts {
		if h.Kind != "domain" && h.Kind != "ip_address" {
			continue
		}
		if !h.Blacklisted && isNonTransportReferenceRole(h.Role) {
			v.References = append(v.References, IOC{Type: h.Kind, Value: h.Value, Stage: stageFor(h.File), Role: h.Role, Source: h.File, RoleEvidence: append([]string(nil), h.RoleEvidence...)})
			continue
		}
		stage, source := stageFor(h.File), h.File
		add(IOC{Type: h.Kind, Value: h.Value, Stage: stage, Role: h.Role, Source: source, RoleEvidence: append([]string(nil), h.RoleEvidence...)})
		// The canonical host remains useful for matching, while concrete
		// endpoint candidates retain their scheme/port/path in the IOC view.
		// Reference-only pages and generic web links stay in References.
		if h.Role == "Configuration endpoint candidate" || h.Role == "C2 / Exfil candidate" {
			for _, endpoint := range h.URLs {
				if role := urlRoles[endpoint]; role != "" && isNonTransportReferenceRole(role) {
					continue
				}
				if networkrefs.IsKnownStaticAssetURL(endpoint) || isIconServiceRoot(endpoint) {
					continue
				}
				// Aggregate recovered endpoint findings already contribute the
				// canonical host IOC. Keep their URL evidence in the finding
				// detail; concrete URL IOCs are reserved for transport/config
				// references and direct native-staging evidence.
				if urlRoles[endpoint] == "" && slices.ContainsFunc(h.RoleEvidence, func(e string) bool { return strings.Contains(e, "recovered.stage_endpoints") }) {
					continue
				}
				add(IOC{Type: "url", Value: endpoint, Stage: stage, Role: h.Role, Source: source, RoleEvidence: append([]string(nil), h.RoleEvidence...)})
			}
		}
	}
	// Preserve the established compact host-reference inventory. Exact recovered
	// URLs remain in its evidence; a reference sharing an operational host keeps
	// its own URL row because there is no contextual host row to contain it.
	referenceHosts := map[string]int{}
	for index, host := range v.References {
		if host.Type == "domain" || host.Type == "ip_address" {
			referenceHosts[host.Stage+"\x00"+strings.ToLower(host.Value)] = index
		}
	}
	for _, ref := range v.References {
		if ref.Type != "url" {
			continue
		}
		u, err := url.Parse(ref.Value)
		if err != nil {
			continue
		}
		index, found := referenceHosts[ref.Stage+"\x00"+strings.ToLower(u.Hostname())]
		if !found {
			continue
		}
		host := &v.References[index]
		for _, proof := range append([]string{"Recovered URL reference: " + ref.Value + " · " + ref.Role}, ref.RoleEvidence...) {
			if !slices.Contains(host.RoleEvidence, proof) {
				host.RoleEvidence = append(host.RoleEvidence, proof)
			}
		}
	}
	v.References = slices.DeleteFunc(v.References, func(ref IOC) bool {
		if ref.Type != "url" {
			return false
		}
		u, err := url.Parse(ref.Value)
		if err != nil {
			return false
		}
		_, found := referenceHosts[ref.Stage+"\x00"+strings.ToLower(u.Hostname())]
		return found
	})
	weakCells := make([]weakCapabilityCells, len(v.Stages))
	for _, item := range r.Findings {
		for _, ev := range item.Evidence {
			if strings.Contains(strings.ToLower(ev.Type), "telegram") || strings.Contains(strings.ToLower(item.RuleID), "telegram") {
				for _, token := range telegramTokenIOC.FindAllString(ev.Snippet, 20) {
					add(IOC{Type: "telegram-token", Value: token, Stage: stageFor(ev.Location.File), Source: ev.Location.File})
				}
			}
		}
		rank := severityDisplayRank(item.Severity)
		if rank < severityDisplayRank("low") {
			continue
		}
		stages := []string{}
		codeStages := []string{}
		attribute := func(loc finding.Location) {
			if loc.File == "" {
				return
			}
			id := stageFor(loc.File)
			if file := r.Files[reportSourcePath(loc.File)]; (file != nil && file.SmaliClass != nil || strings.HasSuffix(strings.ToLower(loc.File), ".smali")) && !slices.Contains(codeStages, id) {
				codeStages = append(codeStages, id)
			}
			if !slices.Contains(stages, id) {
				stages = append(stages, id)
			}
		}
		for _, loc := range item.Locations {
			attribute(loc)
		}
		for _, ev := range item.Evidence {
			attribute(ev.Location)
		}
		// Attribute behavior to code witnesses rather than permission witnesses.
		if len(codeStages) > 0 {
			stages = codeStages
		}
		if len(stages) == 0 {
			stages = []string{"outer"}
		}
		for _, id := range stages {
			idx, ok := stageIndex[id]
			if !ok {
				continue
			}
			stageItem := item
			stageItem.Evidence = nil
			stageItem.Locations = nil
			for _, ev := range item.Evidence {
				if stageFor(ev.Location.File) == id {
					stageItem.Evidence = append(stageItem.Evidence, ev)
				}
			}
			for _, loc := range item.Locations {
				if stageFor(loc.File) == id {
					stageItem.Locations = append(stageItem.Locations, loc)
				}
			}
			stage := &v.Stages[idx]
			stageItem, ok = capabilityAppEvidence(r, stageItem, stage.Package)
			if !ok {
				continue
			}
			var signals []weakCapabilitySignal
			weak := rank < severityDisplayRank("medium")
			if weak {
				signals = capabilityCorroboration(r, stageItem, stage.Package)
			}
			for col, labels := range capabilityLabelsForFinding(r, stageItem) {
				for _, label := range labels {
					if slices.Contains(stage.Capabilities[col], label) {
						continue
					}
					if weak && (col == 0 || col == 1 || col == 4) && !weakCells[idx].corroborates(col, label, signals) {
						continue
					}
					stage.Capabilities[col] = append(stage.Capabilities[col], label)
				}
			}
		}
	}
	for i := range v.Stages {
		for col := range v.Stages[i].Capabilities {
			slices.Sort(v.Stages[i].Capabilities[col])
		}
	}
	slices.SortFunc(v.IOCs, func(a, b IOC) int {
		return strings.Compare(a.Type+"\x00"+a.Value+"\x00"+a.Stage, b.Type+"\x00"+b.Value+"\x00"+b.Stage)
	})
	// One path separator style in output: Windows extraction paths must
	// not mix assets\www\js\… and assets/www/js/… in adjacent rows.
	for _, rows := range [][]IOC{v.IOCs, v.References} {
		for i := range rows {
			rows[i].Source = normalizePath(rows[i].Source)
			for j := range rows[i].RoleEvidence {
				rows[i].RoleEvidence[j] = normalizePath(rows[i].RoleEvidence[j])
			}
		}
	}
	v.Fingerprint = buildCampaignFingerprint(r)
	return v
}

func isIconServiceRoot(endpoint string) bool {
	u, err := url.Parse(endpoint)
	return err == nil && strings.EqualFold(u.Scheme, "https") && strings.EqualFold(u.Hostname(), "img.icons8.com") && u.Path == "/" && u.RawQuery == ""
}

func isNonTransportReferenceRole(role string) bool {
	switch role {
	case "Static asset reference", "Generic web reference", "Local address reference", "Web reference from configuration", "Decoy / Lure Target", "Store / Reference", networkrefs.IMAServiceReferenceRole, networkrefs.GooglePlatformReferenceRole, networkrefs.LocalEmulatorAddressRole, networkrefs.ExternalIPLookupRole, networkrefs.PublicDNSResolverReferenceRole, networkrefs.SDKDocumentationReferenceRole, networkrefs.NetworkBaseReferenceRole, networkrefs.FirebaseDynamicLinkRole, networkrefs.CommentReferenceRole, networkrefs.PlaceholderReferenceRole:
		return true
	}
	return false
}

func capabilityLabels(text string) [5][]string {
	var out [5][]string
	lower := strings.ToLower(text)
	rules := []struct {
		terms []string
		col   int
		label string
	}{
		{[]string{"fake_play", "lure", "phishing", "asset_installer", "dropper", "remote_install"}, 0, "Lure / installation"},
		{[]string{"masquerading"}, 0, "Package / brand impersonation · T1655.001"},
		{[]string{"boot_completed", "persistence", "foreground_service", "device_admin"}, 1, "Persistence / background execution"},
		{[]string{"sms_relay", "sms_forward", "2fa_sms", "sms_collection", "sms_access"}, 2, "SMS collection / relay · T1636.004"},
		{[]string{"ussd", "call_forward"}, 2, "USSD / call forwarding"},
		{[]string{"c2_", "_c2", "exfil", "telegram", "stage_endpoints", "sms_forward", "sms_relay"}, 3, "Command channel / data transfer"},
		{[]string{"anti_debug", "anti_vm", "evasion", "encrypted_asset", "encrypted_dropper", "axml", "archive.extraction_anomalies", "archive_layout", "packed_stub", "packer", "pe-section-entropy", "pe-large-overlay", "elf_trailing_overlay", "vpn_blackhole"}, 4, "Evasion / concealment"},
		{[]string{"archive.manifest_entry_recovered", "empty_dex_padding"}, 4, "Archive anti-parser indicators"},
		{[]string{"firebase.sensitive_data_channel"}, 3, "Possible Firebase data transfer"},
		{[]string{"collection.device_sim_profile"}, 2, "Device / SIM profiling"},
		{[]string{"biometric_lockout_credential_capture"}, 2, "Biometric lockout / lockscreen credential access"},
		{[]string{"biometric_lockout_gesture_retry"}, 2, "Lockscreen gesture retry / biometric lockout attempt"},
		{[]string{"wireless_adb_spake2_tls_pairing"}, 3, "On-device wireless ADB pairing"},
		{[]string{"launcher_alias_switching"}, 4, "Dynamic launcher icon / alias switching"},
		{[]string{"activity_alias_identity_switching"}, 4, "Activity-alias icon / identity switching (launcher role unresolved)"},
		{[]string{"native-remote-control"}, 3, "Native remote shell / screen control"},
		{[]string{"go-frpc"}, 3, "FRP reverse proxy capability"},
	}
	for _, rule := range rules {
		for _, term := range rule.terms {
			if strings.Contains(lower, term) {
				out[rule.col] = append(out[rule.col], rule.label)
				break
			}
		}
	}
	return out
}

func capabilityLabelsForFinding(r *types.AnalysisResult, item finding.Finding) [5][]string {
	out := capabilityLabels(item.RuleID + " " + item.Category)
	notifications, accessibility := false, false
	// An API's role comes from a parsed type/declaration. Generic legacy
	// category names and POST_NOTIFICATIONS do not establish collection.
	inspect := func(text string) {
		text = strings.ToLower(text)
		notifications = notifications || strings.Contains(text, "bind_notification_listener_service") || strings.Contains(text, "android/service/notification/notificationlistenerservice") || strings.Contains(text, "android.service.notification.notificationlistenerservice") || strings.Contains(text, "android/service/notification/statusbarnotification") || strings.Contains(text, "android.service.notification.statusbarnotification")
		accessibility = accessibility || strings.Contains(text, "bind_accessibility_service") || strings.Contains(text, "android/accessibilityservice/accessibilityservice") || strings.Contains(text, "android.accessibilityservice.accessibilityservice") || strings.Contains(text, "android/view/accessibility/accessibilityevent") || strings.Contains(text, "android.view.accessibility.accessibilityevent")
	}
	for _, ev := range item.Evidence {
		inspect(ev.Snippet)
	}
	for _, loc := range item.Locations {
		if f := r.Files[loc.File]; f != nil && f.SmaliClass != nil {
			inspect(f.SmaliClass.SuperClass)
			for _, m := range f.SmaliClass.Methods {
				if loc.Method != "" && loc.Method != m.Name {
					continue
				}
				if loc.Method == "" && loc.Line > 0 && (loc.Line < m.LineStart || loc.Line > m.LineEnd) {
					continue
				}
				for _, call := range m.Invokes {
					inspect(call.Class)
				}
			}
		}
	}
	if notifications {
		out[2] = append(out[2], "Notification access · T1517")
	}
	if accessibility {
		out[2] = append(out[2], "Accessibility access")
	}
	return out
}

func buildCampaignFingerprint(r *types.AnalysisResult) CampaignFingerprint {
	f := CampaignFingerprint{Version: "mega-structural-v1"}
	if r == nil {
		return f
	}
	run := r.Run
	if run == nil {
		run = &types.RunMetadata{}
	}
	f.ArtifactSHA256 = run.ArtifactSHA256
	features := map[string]bool{}
	// A separate normalized profile stays comparable when a builder rotates
	// package names, certificates, resource names and artwork. These generic
	// traits support structural clustering, not operator/family attribution.
	if p := r.ResourceProfile; p != nil && p.GeneratedAttributes >= 32 && p.GeneratedRawResources >= 3 && p.SyncAdapter && p.Authenticator {
		f.ResourceBuilderFeatures = []string{"resources:attr:a_8alpha:mass", "resources:raw:rw_8alpha:cluster", "xml:account-authenticator", "xml:sync-adapter"}
		sum := sha256.Sum256([]byte("mega-resource-builder-v1\n" + strings.Join(f.ResourceBuilderFeatures, "\n")))
		f.ResourceBuilderSHA256 = hex.EncodeToString(sum[:])
		for _, feature := range f.ResourceBuilderFeatures {
			features[feature] = true
		}
	}
	if run.APKSigning != nil {
		for _, c := range run.APKSigning.Certificates {
			if c.SHA256 != "" {
				features["certificate:"+strings.ToLower(c.SHA256)] = true
			}
		}
	}
	if a := run.APKArchive; a != nil {
		if a.LeadingSlashEntries > 0 {
			features["zip:leading-slash"] = true
		}
		if a.NestedManifestEntries > 0 {
			features["zip:nested-manifest"] = true
		}
		for _, x := range a.AXMLAnomalies {
			features[fmt.Sprintf("axml:0x%04x", x.ChunkType)] = true
		}
	}
	f.LureAssets = append([]types.AssetDigest(nil), run.LureAssets...)
	for _, a := range f.LureAssets {
		features["asset:"+a.SHA256] = true
	}
	for feature := range features {
		f.Features = append(f.Features, feature)
	}
	slices.Sort(f.Features)
	if len(f.Features) > 0 {
		sum := sha256.Sum256([]byte(f.Version + "\n" + strings.Join(f.Features, "\n")))
		f.SHA256 = hex.EncodeToString(sum[:])
	}
	return f
}
