package pipeline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/types"
)

func resourceLureFixture(t *testing.T, names, values []string) *types.AnalysisResult {
	t.Helper()
	root := t.TempDir()
	entries := []axml.ResourceEntry{}
	for _, name := range names {
		entries = append(entries, axml.ResourceEntry{Name: name})
	}
	for i, value := range values {
		entries = append(entries, axml.ResourceEntry{Name: "instruction_" + strings.Repeat("x", i+1), Values: []axml.ConfigValue{{Value: value}}})
	}
	table := axml.ResourceTable{Packages: []axml.ResourcePackage{{ID: 0x7f, Types: []axml.ResourceType{
		{Name: "string", Entries: entries},
		{Name: "layout", Entries: []axml.ResourceEntry{{Name: "activity_hidden"}}},
	}}}}
	data, err := json.Marshal(table)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "resources.arsc.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return types.NewAnalysisResult(root)
}

func TestResourceLureCombinationAndBenignPermissions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		names  []string
		values []string
		want   bool
	}{
		{"sms_client", nil, []string{"Set as Default SMS App"}, false},
		{"ordinary_permission_tutorial", nil, []string{"Set as Default SMS App", "Grant Display Over Other Apps Access", "Enable accessibility"}, false},
		{"pixel_guide_only", []string{"pixel_guide_enable_app"}, []string{"Enable accessibility"}, false},
		{"guide_and_two_permissions", []string{"pixel_guide_enable_app", "pixel_guide_step_title"}, []string{"2. Set as Default SMS App", "Grant 'Display Over Other Apps' Access"}, true},
		{"restricted_guide_and_two_permissions", nil, []string{"Allow restricted settings", "Select our app in the SMS app section", "Enable Accessibility"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := resourceLureFixture(t, tc.names, tc.values)
			items := resourceSocialEngineeringFindings(r)
			if (len(items) > 0) != tc.want {
				t.Fatalf("want detection=%v: %+v profile=%+v", tc.want, items, r.ResourceProfile)
			}
			if tc.want && (items[0].Severity != "high" || len(items[0].Evidence) < 3 || items[0].Evidence[0].Digest == "") {
				t.Fatalf("missing severity or resource evidence: %+v", items)
			}
		})
	}
}

func TestResourceProfileCountsUniqueNamesAndParsesXMLRoles(t *testing.T) {
	r := resourceLureFixture(t, nil, nil)
	data, err := os.ReadFile(filepath.Join(r.TargetDir, "resources.arsc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table axml.ResourceTable
	if err := json.Unmarshal(data, &table); err != nil {
		t.Fatal(err)
	}
	table.Packages[0].Types = append(table.Packages[0].Types,
		axml.ResourceType{Name: "attr", Entries: []axml.ResourceEntry{{Name: "a_qwertyui"}, {Name: "a_qwertyui"}, {Name: "a_short"}}},
		axml.ResourceType{Name: "raw", Entries: []axml.ResourceEntry{{Name: "rw_zxcvbnma"}}},
		axml.ResourceType{Name: "xml", Entries: []axml.ResourceEntry{{Name: "random", Values: []axml.ConfigValue{{Value: "res/x.xml"}}}, {Name: "other", Values: []axml.ConfigValue{{Value: "res/y.xml"}}}}})
	data, _ = json.Marshal(table)
	if err := os.WriteFile(filepath.Join(r.TargetDir, "resources.arsc.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(r.TargetDir, "res"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"x.xml": `<sync-adapter/>`, "y.xml": `<account-authenticator/>`} {
		if err := os.WriteFile(filepath.Join(r.TargetDir, "res", name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	p := loadAndroidResourceProfile(r.TargetDir)
	if p.GeneratedAttributes != 1 || p.GeneratedRawResources != 1 || !p.SyncAdapter || !p.Authenticator {
		t.Fatalf("incorrect normalized resource profile: %+v", p)
	}
}

func TestResourceLureAndroidXIDsDoNotSupplyAccessibilityPermission(t *testing.T) {
	r := resourceLureFixture(t, nil, []string{"Set as Default SMS App", "Allow restricted settings"})
	resourcePath := filepath.Join(r.TargetDir, "resources.arsc.json")
	data, err := os.ReadFile(resourcePath)
	if err != nil {
		t.Fatal(err)
	}
	var table axml.ResourceTable
	if err := json.Unmarshal(data, &table); err != nil {
		t.Fatal(err)
	}
	ids := []axml.ResourceEntry{{Name: "accessibility_action_clickable_span", Values: []axml.ConfigValue{{Value: "0"}}}}
	for i := 0; i < 32; i++ {
		ids = append(ids, axml.ResourceEntry{Name: "accessibility_custom_action_" + strconv.Itoa(i), Values: []axml.ConfigValue{{Value: "0"}}})
	}
	table.Packages[0].Types = append(table.Packages[0].Types, axml.ResourceType{Name: "id", Entries: ids})
	saveTable := func() {
		t.Helper()
		data, err := json.Marshal(table)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(resourcePath, data, 0600); err != nil {
			t.Fatal(err)
		}
		r.ResourceProfile = nil
	}
	saveTable()
	if items := resourceSocialEngineeringFindings(r); len(items) != 0 {
		t.Fatalf("AndroidX IDs supplied a second sensitive permission: %+v", items)
	}
	if signals := r.ResourceProfile.Signals["accessibility"]; len(signals) != 0 {
		t.Fatalf("AndroidX IDs leaked into accessibility evidence: %v", signals)
	}
	// SDK IDs must not occupy the three-witness limit and hide real enablement
	// instructions that occur later in the resource table.
	for _, instruction := range []string{"Enable Accessibility", "Allow accessibility access", "Grant accessibility access"} {
		table.Packages[0].Types = append(table.Packages[0].Types, axml.ResourceType{Name: "string", Entries: []axml.ResourceEntry{{Name: "permission_instruction", Values: []axml.ConfigValue{{Value: instruction}}}}})
	}
	saveTable()
	items := resourceSocialEngineeringFindings(r)
	if len(items) != 1 {
		t.Fatalf("real accessibility instructions lost: %+v", items)
	}
	signals := r.ResourceProfile.Signals["accessibility"]
	if len(signals) != 3 {
		t.Fatalf("expected three real instruction witnesses, got %v", signals)
	}
	for _, witness := range signals {
		if !strings.HasPrefix(witness, "string/permission_instruction = ") {
			t.Fatalf("SDK identifier consumed a permission witness: %q", witness)
		}
	}
}
