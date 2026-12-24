package pipeline

import (
	"testing"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

func TestSMSRequestDetectorAndLinker(t *testing.T) {
	det := smsRequestDetector{}
	if !det.SupportsFile(types.FileTypeJSON, "assets/services.json") {
		t.Fatal("expected JSON asset to be supported")
	}
	if !det.SupportsFile(types.FileTypeXML, "res/values/strings.xml") {
		t.Fatal("expected strings.xml to be supported")
	}

	jsonBody := `[
		{"type":"SMS","method":"POST","url":"https://a.example/send","data":{"phone":"{full_phone}"}},
		{"type":"SMS","method":"GET","url":"https://b.example/otp","params":{"phone_number":"{phone}"}}
	]`
	jsonFile := &types.FileAnalysis{Path: "assets/services.json", Type: types.FileTypeJSON}
	det.Detect(&FileDetectContext{Path: "assets/services.json", FileType: types.FileTypeJSON, Content: []byte(jsonBody)}, jsonFile)
	if len(jsonFile.Matches) != 1 || jsonFile.Matches[0].Metadata["rule_id"] != finding.RuleSMSRequestCatalog {
		t.Fatalf("unexpected JSON matches: %#v", jsonFile.Matches)
	}

	xmlBody := `<resources><string name="start">Начать атаку</string><string name="status">Атака на этот номер уже запущена</string></resources>`
	xmlFile := &types.FileAnalysis{Path: "res/values/strings.xml", Type: types.FileTypeXML}
	det.Detect(&FileDetectContext{Path: "res/values/strings.xml", FileType: types.FileTypeXML, Content: []byte(xmlBody)}, xmlFile)
	if len(xmlFile.Matches) != 1 || xmlFile.Matches[0].Metadata["rule_id"] != "resource.phone_attack_status" {
		t.Fatalf("unexpected XML matches: %#v", xmlFile.Matches)
	}

	items := []finding.Finding{
		{RuleID: finding.RuleSMSRequestCatalog, Evidence: jsonFile.Matches[0].Evidence},
		{RuleID: "resource.phone_attack_status", Evidence: xmlFile.Matches[0].Evidence},
	}
	linkSMSRequestEvidence(items)
	if len(items[0].Evidence) != 2 || items[0].Title != "SMS flooding tool indicators" {
		t.Fatalf("expected linked UI evidence, got %#v", items[0])
	}
}
