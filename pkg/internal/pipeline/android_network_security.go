package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/nsc"
	"mega-analyzer/pkg/internal/types"
)

const networkPolicyMaxBytes = 1 << 20

// Analyze the manifest-selected policy after the file workers finish. The
// resource name and the APK filename need not resemble each other: resource
// obfuscators routinely map @xml/network_security_config to res/8G.xml.
func (p *Pipeline) recoverNetworkSecurityConfigs(ctx context.Context, directory string) {
	if p.result == nil || ctx.Err() != nil {
		return
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return
	}
	defer root.Close()
	manifest, err := readNetworkPolicyFile(root, "AndroidManifest.xml", networkPolicyMaxBytes)
	if err != nil {
		return
	}
	manifest = networkPolicyText(manifest)
	ref, debug := networkPolicyManifest(manifest)
	if ref == "" {
		return // Unreferenced resources do not configure the application's TLS.
	}
	var table *axml.ResourceTable
	if data, err := readNetworkPolicyFile(root, "resources.arsc.json", 64<<20); err == nil {
		_ = json.Unmarshal(data, &table)
	}
	if table == nil {
		if data, err := readNetworkPolicyFile(root, "resources.arsc", 256<<20); err == nil {
			table, _ = axml.ParseARSC(data)
		}
	}
	selected := networkPolicyResourcePaths(ref, table)
	// Conventional resource paths remain resolvable in decoded input folders
	// without resources.arsc. When resolution fails, inspect XML root elements
	// for inventory only; an orphan policy must never become an active defect.
	var candidates []string
	if len(selected) > 0 {
		candidates = slices.Clone(selected)
	} else {
		_ = fs.WalkDir(root.FS(), "res", func(name string, entry fs.DirEntry, err error) error {
			if ctx.Err() != nil || len(candidates) >= 8192 {
				return fs.SkipAll
			}
			if err == nil && !entry.IsDir() && strings.EqualFold(path.Ext(name), ".xml") {
				candidates = append(candidates, name)
			}
			return nil
		})
	}
	slices.Sort(candidates)
	budget := 32 << 20
	for _, name := range candidates {
		if ctx.Err() != nil || budget <= 0 {
			break
		}
		data, err := readNetworkPolicyFile(root, name, min(networkPolicyMaxBytes, budget))
		if err != nil {
			continue
		}
		budget -= len(data)
		text := networkPolicyText(data)
		doc := parseNetworkPolicy(text)
		if doc == nil {
			continue
		}
		linked := slices.Contains(selected, name) || networkPolicyConventionalPath(ref, name)
		refs, matches := analyzeNetworkPolicy(name, doc, debug, linked)
		file := p.result.Files[name]
		if file == nil {
			file = &types.FileAnalysis{Path: name, RelPath: name, Type: types.FileTypeXML, Size: int64(len(text))}
		}
		for _, ref := range refs {
			if !slices.ContainsFunc(file.NetworkReferences, func(old types.NetworkReference) bool {
				return old.URL == ref.URL && old.Line == ref.Line && old.Source == ref.Source
			}) {
				file.NetworkReferences = append(file.NetworkReferences, ref)
			}
		}
		for _, match := range matches {
			if slices.ContainsFunc(file.Matches, func(old types.Match) bool { return old.Metadata["rule_id"] == match.Metadata["rule_id"] }) {
				continue
			}
			file.Matches = append(file.Matches, match)
			p.result.Stats.TotalMatches++
			p.result.MatchesByCategory[match.Category]++
			if p.stats != nil {
				p.stats.MatchesTotal.Add(1)
			}
		}
		if len(file.NetworkReferences) > 0 || len(file.Matches) > 0 {
			p.result.Files[name] = file
		}
	}
}

func readNetworkPolicyFile(root *os.Root, name string, limit int) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > int64(limit) {
		return nil, fmt.Errorf("network policy resource is not a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if len(data) > limit {
		return nil, fmt.Errorf("network policy resource exceeds size limit")
	}
	return data, err
}

func networkPolicyText(data []byte) []byte {
	if axml.IsBinaryXML(data) {
		if text, err := axml.Render(data); err == nil {
			return []byte(text)
		}
		return nil
	}
	return data
}

func networkPolicyManifest(data []byte) (string, bool) {
	return nsc.ManifestPolicy(data)
}

func networkPolicyResourcePaths(ref string, table *axml.ResourceTable) []string {
	return nsc.ResolveResourcePaths(ref, table)
}

func networkPolicyConventionalPath(ref, name string) bool {
	return nsc.ConventionalPolicyPath(ref, name)
}

type networkPolicyNode struct {
	name     string
	attrs    map[string]string
	text     string
	line     int
	children []*networkPolicyNode
}

// Token/depth/byte budgets apply to both text and rendered binary resources.
// Return no partial policy when malformed XML is encountered.
func parseNetworkPolicy(data []byte) *networkPolicyNode {
	if len(data) == 0 || len(data) > 4*networkPolicyMaxBytes {
		return nil
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	var root *networkPolicyNode
	var stack []*networkPolicyNode
	for count := 0; count < 32768; count++ {
		offset := int(d.InputOffset())
		token, err := d.Token()
		if err == io.EOF {
			if len(stack) == 0 {
				return root
			}
			return nil
		}
		if err != nil {
			return nil
		}
		switch t := token.(type) {
		case xml.StartElement:
			if len(stack) > 64 || root != nil && len(stack) == 0 {
				return nil
			}
			if root == nil && (t.Name.Local != "network-security-config" || t.Name.Space != "") {
				return nil
			}
			if next := bytes.IndexByte(data[offset:], '<'); next >= 0 {
				offset += next
			}
			n := &networkPolicyNode{name: t.Name.Local, line: types.LineNumberAt(data, offset), attrs: map[string]string{}}
			if t.Name.Space != "" {
				n.name = "" // Namespaced lookalikes are not Android NSC elements.
			}
			for _, attr := range t.Attr {
				if attr.Name.Space == "" {
					n.attrs[attr.Name.Local] = attr.Value
				}
			}
			if len(stack) == 0 {
				root = n
			} else {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, n)
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				n := stack[len(stack)-1]
				if len(n.text)+len(t) > 4096 {
					return nil
				}
				n.text += string(t)
			}
		}
	}
	return nil
}

type networkPolicySettings struct {
	cleartext, userCA bool
	clearNode, caNode *networkPolicyNode
}

func networkPolicySettingsFor(node *networkPolicyNode, inherited networkPolicySettings) networkPolicySettings {
	if value, ok := node.attrs["cleartextTrafficPermitted"]; ok {
		inherited.cleartext = value == "true"
		inherited.clearNode = node
	}
	for _, child := range node.children {
		if child.name != "trust-anchors" {
			continue
		}
		inherited.userCA, inherited.caNode = false, nil
		for _, certificate := range child.children {
			if certificate.name == "certificates" && certificate.attrs["src"] == "user" {
				inherited.userCA, inherited.caNode = true, certificate
			}
		}
	}
	return inherited
}

func analyzeNetworkPolicy(name string, doc *networkPolicyNode, debug, linked bool) ([]types.NetworkReference, []types.Match) {
	base := networkPolicySettings{}
	for _, child := range doc.children {
		if child.name == "base-config" {
			base = networkPolicySettingsFor(child, base)
		}
	}
	var refs []types.NetworkReference
	var clear, ca []finding.Evidence
	addEvidence := func(settings networkPolicySettings, scope string) {
		if !linked {
			return
		}
		if settings.cleartext && settings.clearNode != nil {
			clear = append(clear, finding.NewEvidence("android_network_security_policy", "Explicit cleartext policy", scope+`: cleartextTrafficPermitted="true"`, finding.Location{File: name, Line: settings.clearNode.line}))
		}
		if settings.userCA && settings.caNode != nil {
			ca = append(ca, finding.NewEvidence("android_network_security_policy", "User-installed CA trust anchor", scope+`: <certificates src="user"/>`, finding.Location{File: name, Line: settings.caNode.line}))
		}
	}
	for _, child := range doc.children {
		if child.name == "base-config" {
			addEvidence(base, "base-config")
		}
		if child.name == "debug-overrides" && debug {
			addEvidence(networkPolicySettingsFor(child, networkPolicySettings{}), "debug-overrides (android:debuggable=true)")
		}
	}
	var walk func(*networkPolicyNode, networkPolicySettings)
	walk = func(node *networkPolicyNode, inherited networkPolicySettings) {
		settings := networkPolicySettingsFor(node, inherited)
		for _, domain := range node.children {
			if domain.name != "domain" {
				continue
			}
			host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain.text)), ".")
			if ip := net.ParseIP(host); ip != nil {
				host = ip.String()
			} else if host != "localhost" && !networkrefs.IsURLHostname(host) {
				continue
			}
			// Local scopes still configure the policy and must remain in its
			// evidence, including when comparing the native and sidecar audits.
			// They do not supply an infrastructure reference for IOC reports.
			addEvidence(settings, "domain "+host)
			if host == "localhost" {
				continue
			}
			role := "Network security policy domain"
			if !linked {
				role = "Unresolved network security policy domain"
			}
			proof := fmt.Sprintf("%s:%d · domain policy; includeSubdomains=%s; cleartextTrafficPermitted=%t; user CA trust=%t; runtime contact unverified", name, domain.line, domain.attrs["includeSubdomains"], settings.cleartext, settings.userCA)
			refs = append(refs, types.NetworkReference{URL: host, Line: domain.line, Source: "network-security-config/domain", Role: role, RoleEvidence: []string{proof}})
		}
		for _, child := range node.children {
			if child.name == "domain-config" {
				walk(child, settings)
			}
		}
	}
	for _, child := range doc.children {
		if child.name == "domain-config" {
			walk(child, base)
		}
	}
	var matches []types.Match
	appendMatch := func(rule, title, description string, category types.Category, severity types.Severity, evidence []finding.Evidence) {
		if len(evidence) == 0 {
			return
		}
		m := types.Match{SourceLocation: types.SourceLocation{File: name, Line: evidence[0].Location.Line},
			Categorized: types.Categorized{Category: category}, Scored: types.Scored{Score: float64(types.GetCategoryInfo(category).Priority), Confidence: .99},
			Pattern: evidence[0].Snippet, Context: description, Severity: severity, EvidenceType: "android_network_security_policy", Evidence: evidence,
			Metadata:    map[string]string{"rule_id": rule, "title": title, "finding_kind": "vulnerability", "detector": "android_network_security"},
			Explanation: &finding.Explanation{Status: "configuration", Summary: description, Limitations: []string{"The manifest references this resource policy; configuration variants may depend on Android version. Policy declarations do not prove network contact, malicious infrastructure or successful interception."}}}
		matches = append(matches, m)
	}
	appendMatch("android.network_security.user_ca_trust", "Network security policy trusts user-installed CAs", "The manifest-selected network security policy explicitly adds user-installed certificate authorities to the effective trust anchors. A party with a trusted user CA can authenticate TLS connections in this scope; this expands trust and does not disable all certificate validation.", types.CategoryInsecureTLS, types.SeverityHigh, ca)
	appendMatch("android.network_security.cleartext_permitted", "Network security policy permits cleartext traffic", "The manifest-selected network security policy explicitly permits cleartext traffic in a base or domain scope. An actual HTTP request is not established by the policy alone.", types.CategoryCleartextTraffic, types.SeverityMedium, clear)
	return refs, matches
}
