package pipeline

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// Inspect packaged request definitions. Only aggregate counts and offsets
// are retained. The scanner never contacts a service in the catalog.
type smsRequestDetector struct{}

func (smsRequestDetector) Name() string { return "sms_request_catalog" }

func (smsRequestDetector) SupportsFile(ft types.FileType, name string) bool {
	name = hotspotPathKey(name)
	return ft == types.FileTypeJSON && strings.HasPrefix(name, "assets/") ||
		ft == types.FileTypeXML && strings.HasPrefix(name, "res/values") && path.Base(name) == "strings.xml"
}

func (smsRequestDetector) Detect(ctx *FileDetectContext, file *types.FileAnalysis) {
	if len(ctx.Content) == 0 || len(ctx.Content) > 512<<10 {
		return
	}
	if ctx.FileType == types.FileTypeXML {
		if ev, ok := phoneAttackLabel(ctx); ok {
			addSMSObservation(file, "resource.phone_attack_status", "Phone-targeting interface", ev)
		}
		return
	}
	content := bytes.TrimSpace(ctx.Content)
	if len(content) == 0 || content[0] != '[' || !bytes.Contains(bytes.ToLower(content), []byte("phone")) {
		return
	}
	var rows []json.RawMessage
	if json.Unmarshal(content, &rows) != nil || len(rows) > 2048 {
		return
	}
	hosts := map[string]bool{}
	count, firstLine := 0, 0
	for _, row := range rows {
		host := smsTemplateHost(row)
		if host == "" {
			continue
		}
		hosts[host] = true
		count++
		if firstLine == 0 {
			firstLine = types.LineNumberAt(ctx.Content, bytes.Index(ctx.Content, row))
		}
	}
	if len(hosts) >= 2 {
		loc := finding.Location{File: ctx.Path, Line: firstLine}
		summary := fmt.Sprintf("%d SMS request templates with phone-number placeholders across %d distinct hostnames", count, len(hosts))
		ev := finding.NewEvidence("sms_request_templates", "Packaged HTTP request definitions", summary, loc)
		ev.Count = len(hosts)
		addSMSObservation(file, finding.RuleSMSRequestCatalog, "SMS requests to multiple web services", ev)
	}
}

var smsPhonePlaceholder = regexp.MustCompile("(?i)\\{(?:full_phone|phone_number|phone(?::[^{}[:space:]]{1,64})?)\\}")

func smsTemplateHost(raw json.RawMessage) string {
	var row struct {
		Type, Method, URL string
		Params, Data map[string]json.RawMessage
	}
	if json.Unmarshal(raw, &row) != nil || !strings.EqualFold(row.Type, "SMS") ||
		!(strings.EqualFold(row.Method, "GET") || strings.EqualFold(row.Method, "POST")) {
		return ""
	}
	u, err := url.Parse(row.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Hostname() == "" {
		return ""
	}
	for _, fields := range []map[string]json.RawMessage{row.Params, row.Data} {
		for key, value := range fields {
			switch strings.ToLower(key) {
			case "phone", "phone_number", "phone_login", "telephone", "mobile", "number":
				var s string
				if json.Unmarshal(value, &s) == nil && smsPhonePlaceholder.MatchString(s) {
					return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
				}
			}
		}
	}
	return ""
}

// Require both an operator action and a status explicitly targeting a phone
// number. A game button, a permission name or an anti-spam tip is insufficient.
func phoneAttackLabel(ctx *FileDetectContext) (finding.Evidence, bool) {
	var catalog struct {
		XMLName xml.Name
		Labels []string `xml:"string"`
	}
	if xml.Unmarshal(ctx.Content, &catalog) != nil || catalog.XMLName.Local != "resources" {
		return finding.Evidence{}, false
	}
	start, status := false, ""
	for _, label := range catalog.Labels {
		label = strings.TrimSpace(label)
		switch strings.ToLower(label) {
		case "start attack", "start sms attack", "начать атаку", "почати атаку":
			start = true
		case "the attack on this number has already been launched", "attack on this number has already started",
			"атака на этот номер уже запущена", "атака на этот номер уже началась", "атака на цей номер уже розпочалася":
			status = label
		}
	}
	if !start || status == "" {
		return finding.Evidence{}, false
	}
	loc := finding.Location{File: ctx.Path}
	if offset := bytes.Index(ctx.Content, []byte(status)); offset >= 0 {
		loc.Line = types.LineNumberAt(ctx.Content, offset)
	}
	return finding.NewEvidence("phone_attack_ui", "Operator controls and phone-targeted status in Android string resources", status, loc), true
}

func addSMSObservation(file *types.FileAnalysis, rule, title string, ev finding.Evidence) {
	m := newMatch(types.CategoryNetwork, ev.Location.File, ev.Location.Line, title, ev.Snippet, false)
	m.Metadata["rule_id"], m.Metadata["detector"], m.Metadata["finding_kind"] = rule, "sms_request_catalog", "inventory"
	m.Evidence = []finding.Evidence{ev}
	m.Explanation = &finding.Explanation{Status: "observation", Summary: ev.Description,
		Limitations: []string{"Request execution, volume and delivery require separate evidence."}}
	file.Matches = append(file.Matches, m)
}

func linkSMSRequestEvidence(items []finding.Finding) {
	var ui *finding.Evidence
	for _, item := range items {
		if item.RuleID != "resource.phone_attack_status" {
			continue
		}
		for i := range item.Evidence {
			ev := &item.Evidence[i]
			if ev.Type == "phone_attack_ui" && (ui == nil || ev.Location.File < ui.Location.File) {
				ui = ev
			}
		}
	}
	if ui == nil {
		return
	}
	for i := range items {
		item := &items[i]
		if item.RuleID != finding.RuleSMSRequestCatalog {
			continue
		}
		item.Title = "SMS flooding tool indicators"
		item.Description = "The catalog supplies the same kind of phone-number input to multiple SMS services. The interface offers to start an attack on a selected number."
		item.Evidence = append(item.Evidence, *ui)
		item.Locations = append(item.Locations, ui.Location)
		item.Explanation = &finding.Explanation{Status: "needs_context", Summary: item.Description,
			Limitations: []string{"These resources establish the advertised purpose. Actual delivery and compromise of the device owner require independent evidence."}}
	}
}
