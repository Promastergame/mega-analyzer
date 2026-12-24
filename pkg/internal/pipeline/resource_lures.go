package pipeline

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func resourceSocialEngineeringFindings(result *types.AnalysisResult) []finding.Finding {
	if result == nil {
		return nil
	}
	if result.ResourceProfile == nil {
		result.ResourceProfile = loadAndroidResourceProfile(result.TargetDir)
	}
	p := result.ResourceProfile
	has := func(key string) bool { return len(p.Signals[key]) > 0 }
	permissions := 0
	for _, key := range []string{"default_sms", "overlay", "accessibility"} {
		if has(key) {
			permissions++
		}
	}
	// Routine SMS clients and accessibility utilities explain their own
	// permissions. Require multiple capabilities and a separate deceptive or
	// restricted-settings guide signal before producing a risk finding.
	deception := has("hidden_screen") || has("system_mask")
	if permissions < 2 || !(has("restricted_settings") || has("pixel_guide") && deception) {
		return nil
	}
	severity := "medium"
	if deception && (has("restricted_settings") || has("pixel_guide")) {
		severity = "high"
	}
	desc := "Resources combine requests for multiple sensitive Android roles/permissions with a restricted-settings or device-specific enablement guide."
	if deception {
		desc += " Concealed or system-themed UI resource names co-occur with these instructions."
	}
	desc += " Review possible social engineering before granting SMS, overlay or accessibility access."
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: "resources.social_engineering_lure", Detector: "android_resource_profile", Kind: finding.KindMalware,
		Category: string(types.CategoryMalware), Title: "Sensitive-permission lure in Android resources",
		Description: desc, Severity: severity, Confidence: 0.88,
		EvidenceType: "resource_profile", Evidence: desc,
		Location: finding.Location{File: "resources.arsc"},
	})
	keys := make([]string, 0, len(p.Signals))
	for key := range p.Signals {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, witness := range p.Signals[key] {
			item.Evidence = append(item.Evidence, finding.NewEvidence("resource_string", key, witness, finding.Location{File: "resources.arsc"}))
		}
	}
	item.Explanation = &finding.Explanation{Status: "heuristic", Summary: desc,
		Limitations: []string{"Resource text establishes UI content, not that the screen is displayed, permissions are granted, SMS are stolen, or a restricted-setting bypass succeeds. The pattern does not identify a malware family."},
		NextChecks:  []string{"Trace the permission screens and manifest-declared services into the loaded code."}}
	return []finding.Finding{item}
}

func loadAndroidResourceProfile(directory string) *types.AndroidResourceProfile {
	p := &types.AndroidResourceProfile{Signals: map[string][]string{}}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return p
	}
	defer root.Close()
	var table *axml.ResourceTable
	if data, err := readNetworkPolicyFile(root, "resources.arsc", 64<<20); err == nil {
		table, _ = axml.ParseARSC(data)
	}
	if table == nil {
		if data, err := readNetworkPolicyFile(root, "resources.arsc.json", 32<<20); err == nil {
			_ = json.Unmarshal(data, &table)
		}
	}
	if table == nil {
		return p
	}
	seen := map[string]bool{}
	xmlPaths := map[string]bool{}
	for _, pkg := range table.Packages {
		for _, typ := range pkg.Types {
			for _, entry := range typ.Entries {
				identity := fmt.Sprintf("%d/%s/%s", pkg.ID, typ.Name, entry.Name)
				if !seen[identity] {
					seen[identity] = true
					if typ.Name == "attr" && generatedResourceName(entry.Name, "a_") {
						p.GeneratedAttributes++
					}
					if typ.Name == "raw" && generatedResourceName(entry.Name, "rw_") {
						p.GeneratedRawResources++
					}
				}
				resourceLureSignals(p, typ.Name+"/"+entry.Name, true)
				for _, value := range entry.Values {
					resourceLureSignals(p, typ.Name+"/"+entry.Name+" = "+value.Value, false)
					if typ.Name == "xml" && strings.HasPrefix(value.Value, "res/") && path.Ext(value.Value) == ".xml" && len(xmlPaths) < 8192 {
						xmlPaths[value.Value] = true
					}
				}
			}
		}
	}
	paths := make([]string, 0, len(xmlPaths))
	for name := range xmlPaths {
		paths = append(paths, name)
	}
	sort.Strings(paths)
	budget := 16 << 20
	for _, name := range paths {
		if budget <= 0 {
			break
		}
		data, err := readNetworkPolicyFile(root, name, min(1<<20, budget))
		if err != nil {
			continue
		}
		budget -= len(data)
		decoder := xml.NewDecoder(bytes.NewReader(networkPolicyText(data)))
		for {
			token, err := decoder.Token()
			if err != nil {
				break
			}
			if start, ok := token.(xml.StartElement); ok {
				p.SyncAdapter = p.SyncAdapter || start.Name.Local == "sync-adapter"
				p.Authenticator = p.Authenticator || start.Name.Local == "account-authenticator"
				break
			}
		}
	}
	return p
}

func generatedResourceName(name, prefix string) bool {
	if !strings.HasPrefix(name, prefix) || len(name) != len(prefix)+8 {
		return false
	}
	for _, c := range name[len(prefix):] {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}

func resourceLureSignals(p *types.AndroidResourceProfile, text string, name bool) {
	s := strings.ToLower(strings.NewReplacer("_", " ", "-", " ", "’", "'").Replace(text))
	add := func(key string) {
		for _, old := range p.Signals[key] {
			if old == text {
				return
			}
		}
		if len(p.Signals[key]) < 3 {
			if len(text) > 512 {
				text = text[:512]
			}
			p.Signals[key] = append(p.Signals[key], text)
		}
	}
	if strings.Contains(s, "default sms") || strings.Contains(s, "sms app") && (strings.Contains(s, "select") || strings.Contains(s, "set ")) {
		add("default_sms")
	}
	if strings.Contains(s, "display over other apps") || strings.Contains(s, "draw over other apps") || strings.Contains(s, "overlay") && (strings.Contains(s, "permission") || strings.Contains(s, "grant")) {
		add("overlay")
	}
	// A resource identifier mentioning accessibility is not a request to
	// enable a service. AndroidX supplies clickable-span/custom-action IDs
	// to ordinary apps; require enablement language even for resource names.
	if strings.Contains(s, "accessibility") && (strings.Contains(s, "enable") || strings.Contains(s, "allow") || strings.Contains(s, "grant")) {
		add("accessibility")
	}
	if strings.Contains(s, "restricted settings") || strings.Contains(s, "restricted setting") {
		add("restricted_settings")
	}
	if name && strings.Contains(s, "pixel guide") {
		add("pixel_guide")
	}
	if name && strings.Contains(s, "layout/activity hidden") {
		add("hidden_screen")
	}
	if name && (strings.Contains(s, "/ic system service") || strings.Contains(s, "/system service label")) {
		add("system_mask")
	}
}
