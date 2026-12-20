package report

import (
	"fmt"
	"html"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

type NetworkIndicatorView struct {
	Value string
	Kind  string
	// URLs preserves the scheme, explicit port and path for transport
	// indicators. Value remains the canonical host/IP used for grouping.
	URLs         []string
	File         string
	Ports        []string
	Recovered    bool
	Role         string
	Blacklisted  bool
	RoleEvidence []string
}

// emailSyntaxRe validates the address after residue stripping; the escaped
// control prefixes string extraction leaves behind never survive it.
var emailSyntaxRe = regexp.MustCompile(`^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$`)

// escapeResidueRe drops smali escape sequences (\u0013, \n…) that extraction
// can leave glued to a captured address.
var escapeResidueRe = regexp.MustCompile(`\\?u[0-9a-fA-F]{4}|\\[nrtbfv]`)

// aospCertEmails — the emails baked into the AOSP test/release certificates;
// they sign thousands of benign repacked APKs and are not IOCs.
var aospCertEmails = map[string]bool{
	"android@android.com":      true,
	"security@android.com":     true,
	"android-build@google.com": true,
}

// isRecoveredContainerRelPath mirrors the pipeline's recovered-container
// detection for report-side source annotation.
func isRecoveredContainerRelPath(path string) bool {
	slash := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	return strings.Contains(slash, "(staged-stream-recovered)") ||
		strings.Contains(slash, "(offline-recovered)") ||
		strings.Contains(slash, "#code/") ||
		strings.Contains(slash, "recovered_code/") ||
		strings.Contains(slash, "!/")
}

func (b *ViewBuilder) buildNetworkIndicators() []NetworkIndicatorView {
	if b.result == nil {
		return nil
	}
	paths := make([]string, 0, len(b.result.Files))
	for path := range b.result.Files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	// Domains flagged by the local malware-domain blacklist (medium module).
	// The sidecar report keeps only hits; marking them here puts the verdict
	// next to the host instead of hiding it in a separate file.
	blacklisted := make(map[string]struct{})
	for _, af := range b.result.ArtifactFindings {
		if rest, ok := strings.CutPrefix(af.Reason, "Malware domain: "); ok {
			domain, _, _ := strings.Cut(rest, " (")
			domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
			if domain != "" {
				blacklisted[domain] = struct{}{}
			}
		}
	}
	items := make(map[string]NetworkIndicatorView)
	transportEvidence := make(map[string][]string)
	sdkServiceEvidence := make(map[string][]string)
	independentServiceHosts := make(map[string]bool)
	referenceOnlyRoles := make(map[string]string)
	independentNetworkEvidence := make(map[string]bool)
	omittedSourceHosts := make(map[string]bool)
	ownership := filter.NewFilter()
	canonicalSource := func(sourcePath string) string {
		if file := b.result.Files[sourcePath]; file != nil {
			if file.SmaliClass != nil && file.SmaliClass.Name != "" {
				class := strings.TrimSuffix(strings.TrimPrefix(file.SmaliClass.Name, "L"), ";")
				return "smali/" + strings.ReplaceAll(class, ".", "/") + ".smali"
			}
			if file.RelPath != "" {
				return filter.CanonicalSmaliPath(file.RelPath)
			}
		}
		return filter.CanonicalSmaliPath(sourcePath)
	}
	sourceSDK := func(file string) (string, bool) {
		// Source may carry a report line suffix; classification uses the class
		// path, including the owning path inside recovered DEX containers.
		sourcePath := file
		if index := strings.LastIndexByte(sourcePath, ':'); index >= 0 {
			if _, err := strconv.Atoi(sourcePath[index+1:]); err == nil {
				sourcePath = sourcePath[:index]
			}
		}
		sdk := ownership.ClassifyForPipeline(canonicalSource(sourcePath)).IsLibrary
		if source := b.result.Files[sourcePath]; source != nil && source.IsLibrary && !source.IsAppCode {
			sdk = true
		}
		return sourcePath, sdk
	}
	add := func(value, file string, recovered bool) {
		value = strings.TrimSpace(value)
		referenceOnlyRole := networkrefs.ReferenceOnlyNetworkRole(value)
		sourcePath, sdk := sourceSDK(file)
		recovered = recovered || isRecoveredContainerRelPath(sourcePath)
		if networkrefs.IsLicenseReference(value, sourcePath) {
			return
		}
		omit, contextualRole := networkrefs.ReferenceContext(value, sdk)
		parsedValue, _ := url.Parse(value)
		contextHost := value
		if parsedValue != nil && parsedValue.Hostname() != "" {
			contextHost = parsedValue.Hostname()
		}
		contextKey := sourcePath + "\x00" + strings.ToLower(contextHost)
		_, blacklistedHost := blacklisted[strings.ToLower(contextHost)]
		if omit && !blacklistedHost {
			omittedSourceHosts[contextKey] = true
			return
		}
		if (parsedValue == nil || parsedValue.Hostname() == "") && omittedSourceHosts[contextKey] && !blacklistedHost {
			// A detector repeats the host metadata of the same omitted URL.
			return
		}
		host, port := value, ""
		endpointURL := ""
		explicitURL := false
		if parsed, err := url.Parse(value); err == nil && parsed.Scheme != "" && parsed.Hostname() != "" {
			value, host, port = parsed.Host, parsed.Hostname(), parsed.Port()
			if slices.Contains([]string{"http", "https", "ws", "wss"}, strings.ToLower(parsed.Scheme)) {
				// URLs in reports are useful for IOC triage, but query strings and
				// fragments can carry credentials or user data. Keep the transport,
				// host, port and path while dropping those values and userinfo.
				parsed.User = nil
				parsed.RawQuery, parsed.Fragment, parsed.RawFragment = "", "", ""
				parsed.ForceQuery = false
				endpointURL = parsed.String()
			}
			explicitURL = true
		} else if bareHost, barePort, err := net.SplitHostPort(value); err == nil {
			host, port = bareHost, barePort
			explicitURL = true // host:port also supplies explicit address context
		}
		if value == "" || strings.ContainsAny(value, " \t\r\n/\\@?#") || strings.Contains(value, "...") {
			return
		}
		if !explicitURL && networkrefs.IsOIDLiteral(value) {
			return
		}
		kind := "domain"
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if ip := net.ParseIP(host); ip != nil {
			kind = "ip_address"
			host = ip.String()
		} else if !strings.Contains(host, ".") || strings.Contains(host, ":") ||
			(!explicitURL && !networkrefs.IsRecoveredHostname(host) && !hasNetworkPolicyDomainReference(b.result.Files[sourcePath], host)) || (explicitURL && !networkrefs.IsURLHostname(host)) {
			return
		}
		if port != "" {
			number, err := strconv.ParseUint(port, 10, 16)
			if err != nil || number == 0 {
				return
			}
			port = strconv.FormatUint(number, 10)
		}
		key := kind + ":" + host
		if referenceOnlyRole != "" {
			referenceOnlyRoles[key] = referenceOnlyRole
		} else if explicitURL {
			// Retain the original URL classification before removing queries
			// for display. An arbitrary endpoint on a public service is not
			// made harmless by another reference to that service's home page.
			independentNetworkEvidence[key] = true
		}
		if role := networkrefs.SDKServiceReferenceRole(host, canonicalSource(sourcePath)); role != "" {
			proof := normalizePath(file) + " · " + role
			if !slices.Contains(sdkServiceEvidence[key], proof) {
				sdkServiceEvidence[key] = append(sdkServiceEvidence[key], proof)
			}
		} else {
			independentServiceHosts[key] = true
		}
		item, found := items[key]
		if !found {
			item = NetworkIndicatorView{Value: host, Kind: kind, File: normalizePath(file), Role: networkrefs.KnownHostRole(host)}
			if contextualRole != "" {
				item.Role = contextualRole
			}
			if item.Role == "" {
				if brand := networkrefs.SimilarBrandDomain(host); brand != "" {
					item.Role = "Possible lookalike of " + brand
				}
			}
			if _, hit := blacklisted[host]; hit {
				item.Blacklisted = true
			}
		} else if isNonTransportReferenceRole(item.Role) && contextualRole == "" && explicitURL {
			// An independent endpoint witness takes precedence over an icon or
			// homepage reference on the same host.
			item.Role, item.File = networkrefs.KnownHostRole(host), normalizePath(file)
		}
		if endpointURL != "" && !slices.Contains(item.URLs, endpointURL) {
			item.URLs = append(item.URLs, endpointURL)
		}
		if port != "" && !slices.Contains(item.Ports, port) {
			item.Ports = append(item.Ports, port)
		}
		if recovered && !item.Recovered {
			item.File = normalizePath(file)
		}
		item.Recovered = item.Recovered || recovered
		items[key] = item
	}
	addEmail := func(value, file string) {
		value = strings.TrimSpace(value)
		if value == "" || !strings.Contains(value, "@") {
			return
		}
		// String extraction can leave escape residue and raw control bytes
		// glued to the address (observed: "\u0013android@android.com" from a
		// smali constant). Strip them before validation.
		cleaned := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, value)
		cleaned = escapeResidueRe.ReplaceAllString(cleaned, "")
		if cleaned == "" || strings.ContainsAny(cleaned, " \t\r\n") || !emailSyntaxRe.MatchString(cleaned) {
			return
		}
		lower := strings.ToLower(cleaned)
		// AOSP test/release certificate emails (android@android.com) sign
		// thousands of benign repacked APKs — not an indicator.
		if aospCertEmails[lower] || networkrefs.IsSSHProtocolIdentifier(lower) {
			return
		}
		if _, sdk := sourceSDK(file); sdk {
			if omit, _ := networkrefs.ReferenceContext(lower, true); omit {
				return
			}
		}
		key := "email:" + lower
		if _, found := items[key]; !found {
			items[key] = NetworkIndicatorView{Value: cleaned, Kind: "email", File: normalizePath(file), Recovered: isRecoveredContainerRelPath(reportSourcePath(file))}
		}
	}
	for _, path := range paths {
		file := b.result.Files[path]
		if file == nil {
			continue
		}
		// Address inventory is independent of vulnerability/SDK filtering. Read
		// parsed literals and recovered plaintext, never arbitrary binary blobs
		// such as the Brotli dictionary.
		for _, ref := range literalNetworkReferences(file) {
			source := path
			if ref.line > 0 {
				source = fmt.Sprintf("%s:%d", path, ref.line)
			}
			add(ref.value, source, ref.recovered)
		}
		// Compression dictionaries are source data, not endpoint evidence. The
		// endpoint detector can still leave URL-looking matches on their parsed
		// fragments; do not re-introduce those matches into the report inventory.
		if networkrefs.IsCompressionDictionaryPath(file.Path) {
			continue
		}
		for _, match := range file.Matches {
			switch match.Category {
			case types.CategoryNetwork:
				if match.Metadata["rule_id"] == "network.static_asset_reference" {
					// Helper workers return detector matches independently of
					// source references; retain their icon inventory as well.
					add(match.Pattern, path, false)
				}
			case types.CategoryEmailAddress:
				addEmail(match.Pattern, path)
				addEmail(match.Text, path)
			case types.CategoryNetworkEndpoint, types.CategorySuspiciousURL, types.CategoryHardcodedIP, types.CategoryCleartextTraffic:
				source := path
				if section, offset := match.Metadata["elf_section"], match.Metadata["file_offset"]; section != "" && offset != "" {
					source += " (" + section + " " + offset + ")"
				}
				add(match.Pattern, source, false)
				add(match.Text, source, false)
				if host := match.Metadata["host"]; host != "" {
					if port := match.Metadata["port"]; port != "" {
						host = net.JoinHostPort(host, port)
					}
					add(host, path, false)
				}
			case types.CategoryServerCheck:
				// SERVER_CHECK matches carry the host metadata for every API
				// endpoint referenced by the code. The recovered second stage
				// reports its C2 through this category, so dropping it hid
				// api.globalgamingplatform.com / api.telegram.org from this
				// section while the finding itself listed them. Library files
				// keep their endpoints out — they inflate the table without
				// triage value.
				if !file.IsAppCode {
					continue
				}
				if host := match.Metadata["host"]; host != "" {
					if port := match.Metadata["port"]; port != "" {
						host = net.JoinHostPort(host, port)
					}
					add(host, path, isRecoveredContainerRelPath(path))
				}
			}
		}
		for _, artifact := range file.RecoveredArtifacts {
			switch artifact.Kind {
			case "url", "domain", "ip_address":
				add(artifact.Preview, path, true)
			case "endpoint_config_candidate", "endpoint_url_template":
				value := artifact.Preview
				if artifact.Kind == "endpoint_config_candidate" {
					// Static configuration candidates are useful IOCs even when
					// runtime endpoint selection has not been established.
					add(value, path, true)
				}
				items[artifact.Kind+":"+value] = NetworkIndicatorView{
					Value: value, Kind: artifact.Kind, Recovered: true,
					File: fmt.Sprintf("%s:%d", normalizePath(path), artifact.SourceLine),
				}
			}
		}
	}
	// Canonical recovered endpoint findings may carry URLs that do not have
	// endpoint-category legacy matches. Consume their typed evidence directly;
	// prefer individual endpoint witnesses over the aggregate prose witness.
	endpointURL := regexp.MustCompile(`https?://[^\s<>"'()（）]+`)
	for _, item := range b.result.Findings {
		if item.RuleID != "recovered.stage_endpoints" {
			continue
		}
		for i := len(item.Evidence) - 1; i >= 0; i-- {
			evidence := item.Evidence[i]
			if evidence.Type != "recovered_endpoint" {
				continue
			}
			source := evidence.Location.File
			if evidence.Location.Line > 0 {
				source = fmt.Sprintf("%s:%d", source, evidence.Location.Line)
			}
			for _, value := range endpointURL.FindAllString(evidence.Snippet, 32) {
				add(strings.TrimRight(value, ".,;"), source, true)
			}
		}
	}
	// These two finding families retain concrete endpoint strings in typed
	// evidence even when their recovered source is a binary or helper method
	// without a separate NetworkReference record.
	endpointPattern := regexp.MustCompile(`(?i)\b(?:https?|wss?)://[^\s<>"'()（）]+`)
	for _, item := range b.result.Findings {
		if item.RuleID != "recovered.stage_endpoints" && item.RuleID != "android.dropper.remote_native_payload_staging" {
			continue
		}
		for _, evidence := range item.Evidence {
			if item.RuleID == "recovered.stage_endpoints" && evidence.Type != "recovered_endpoint" {
				continue
			}
			for _, raw := range endpointPattern.FindAllString(evidence.Snippet, 32) {
				value := strings.TrimRight(raw, ".,;]}")
				if value == "" {
					continue
				}
				source := evidence.Location.File
				if evidence.Location.Line > 0 {
					source = fmt.Sprintf("%s:%d", source, evidence.Location.Line)
				}
				add(value, source, true)
				u, err := url.Parse(value)
				if err != nil || u.Hostname() == "" {
					continue
				}
				host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
				kind := "domain"
				if net.ParseIP(host) != nil {
					kind = "ip_address"
				}
				key := kind + ":" + host
				proof := normalizePath(source) + " · " + item.RuleID
				if item.RuleID == "recovered.stage_endpoints" {
					proof += " inventories a recovered URL candidate; runtime request unverified"
				} else {
					proof += " identifies a network staging endpoint"
				}
				transportEvidence[key] = append(transportEvidence[key], proof)
			}
		}
	}
	result := make([]NetworkIndicatorView, 0, len(items))
	roleIndex := buildHostRoleIndex(b.result)
	for key, item := range items {
		hasStagingEvidence := false
		policyContext := false
		if role := roleIndex[item.Value]; role.role != "" {
			// Network-security policy references to private/loopback IPs are
			// local context. Keep that role on the aggregate host; an explicit
			// URL witness is handled below and can still promote it to an IOC.
			if role.role == "Network security policy domain" && item.Role == "Local address reference" {
				policyContext = true
				for _, proof := range role.evidence {
					if !slices.Contains(item.RoleEvidence, proof) {
						item.RoleEvidence = append(item.RoleEvidence, proof)
					}
				}
			} else {
				item.Role, item.RoleEvidence = role.role, role.evidence
			}
		}
		if evidence := transportEvidence[key]; len(evidence) > 0 {
			staging := slices.ContainsFunc(evidence, func(proof string) bool {
				return strings.Contains(proof, "android.dropper.remote_native_payload_staging")
			})
			hasStagingEvidence = staging
			if staging && (item.Role == "" || isNonTransportReferenceRole(item.Role)) {
				item.Role = "C2 / Exfil candidate"
			} else if !staging && item.Role == "" {
				item.Role = "Configuration endpoint candidate"
			}
			for _, proof := range evidence {
				if !slices.Contains(item.RoleEvidence, proof) {
					item.RoleEvidence = append(item.RoleEvidence, proof)
				}
			}
		}
		// SDK request bodies can provide transport roles as well. A service
		// constant found solely in IMA remains context; independent app/config
		// witnesses, typed staging evidence and blacklist hits retain IOC status.
		if evidence := sdkServiceEvidence[key]; len(evidence) > 0 && !independentServiceHosts[key] && !item.Blacklisted && len(transportEvidence[key]) == 0 {
			item.Role = networkrefs.IMAServiceReferenceRole
			for _, proof := range evidence {
				if !slices.Contains(item.RoleEvidence, proof) {
					item.RoleEvidence = append(item.RoleEvidence, proof)
				}
			}
		}
		// Policy domains and traced request arguments describe use, but cannot
		// turn Android's fixed emulator-to-host alias into an external IOC.
		if _, role := networkrefs.ReferenceContext(item.Value, false); role == networkrefs.LocalEmulatorAddressRole {
			item.Role = role
		}
		// A familiar documentation/share URL is context only while it lacks
		// independent request or staging evidence. Preserve bounded call-site
		// roles even when the endpoint uses a conventional reference path.
		indexedRole := roleIndex[item.Value].role
		if role := referenceOnlyRoles[key]; role != "" && !item.Blacklisted && !independentNetworkEvidence[key] && !hasStagingEvidence && (indexedRole == "" || isNonTransportReferenceRole(indexedRole)) {
			item.Role = role
		}
		if independentNetworkEvidence[key] && !item.Blacklisted {
			switch item.Role {
			case networkrefs.ExternalIPLookupRole, networkrefs.PublicDNSResolverReferenceRole, networkrefs.SDKDocumentationReferenceRole, networkrefs.NetworkBaseReferenceRole, networkrefs.FirebaseDynamicLinkRole, "Generic web reference":
				item.Role = "Multiple references; transport use unresolved"
			case "Local address reference":
				if ip := net.ParseIP(item.Value); ip != nil && item.Value != "10.0.2.2" && !policyContext {
					item.Role = "Multiple references; transport use unresolved"
				}
			}
		}
		slices.SortFunc(item.Ports, func(a, b string) int {
			if len(a) != len(b) {
				return len(a) - len(b)
			}
			return strings.Compare(a, b)
		})
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Value != result[j].Value {
			return result[i].Value < result[j].Value
		}
		return result[i].Kind < result[j].Kind
	})
	return result
}

func (r *MarkdownRenderer) renderNetworkIndicators(items []NetworkIndicatorView) {
	if len(items) == 0 {
		return
	}
	lang := r.opts.Language
	r.sb.WriteString(lang.pick("## Recovered Network Indicators\n\n", "## Сетевые индикаторы\n\n"))
	r.sb.WriteString(lang.pick("Static host and address references, including decoded configuration candidates. The selected URL and actual connections remain unverified.\n\n", "Хосты и адреса из кода, включая кандидаты из декодированной конфигурации. Выбранный URL и фактические подключения не подтверждены.\n\n"))
	r.sb.WriteString(lang.pick("| Host/address | Kind | Ports | Role | Recovered | Source |", "| Хост или адрес | Тип | Порты | Назначение | Восстановлено | Источник |") + "\n|---|---|---|---|---|---|\n")
	for i, item := range items {
		if i >= 100 {
			break
		}
		kind, role := networkIndicatorLabels(lang, item)
		fmt.Fprintf(r.sb, "| `%s` | %s | %s | %s | %s | `%s` |\n", mdCell(item.Value), mdCell(kind), strings.Join(item.Ports, ", "), mdCell(role), networkRecoveredLabel(lang, item.Recovered), mdCell(item.File))
	}
	if len(items) > 100 {
		fmt.Fprintf(r.sb, "\n%d additional network references are available in the JSON export (-json-export=full).\n", len(items)-100)
	}
	r.sb.WriteString("\n---\n\n")
}

func (r *HTMLReporter) buildNetworkIndicators(sb htmlWriter, items []NetworkIndicatorView) {
	if len(items) == 0 {
		return
	}
	sb.WriteString(`<section class="section" id="network-indicators"><h2 class="section-title">` + r.ui("Network indicators") + `</h2><p class="section-desc">` + r.ui("Hosts and addresses referenced in the code. Network traffic is needed to confirm a connection.") + `</p><table><thead><tr><th>` + r.ui("Host or address") + `</th><th>` + r.ui("Type") + `</th><th>` + r.mdOpts.Language.pick("Ports", "Порты") + `</th><th>` + r.ui("Purpose") + `</th><th>` + r.ui("Recovered") + `</th><th>` + r.ui("Source") + `</th></tr></thead><tbody>`)
	for i, item := range items {
		if i >= 100 {
			break
		}
		kind, role := networkIndicatorLabels(r.mdOpts.Language, item)
		fmt.Fprintf(sb, "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td title=\"%s\">%s</td><td>%s</td><td><code>%s</code></td></tr>",
			html.EscapeString(item.Value), html.EscapeString(kind), strings.Join(item.Ports, ", "), html.EscapeString(strings.Join(item.RoleEvidence, "; ")), html.EscapeString(role), networkRecoveredLabel(r.mdOpts.Language, item.Recovered), html.EscapeString(item.File))
	}
	sb.WriteString(`</tbody></table></section>`)
}

func networkRecoveredLabel(lang Language, recovered bool) string {
	if recovered {
		return lang.pick("Yes", "Да")
	}
	return lang.pick("No", "Нет")
}

func networkIndicatorLabels(lang Language, item NetworkIndicatorView) (string, string) {
	if item.Blacklisted {
		return lang.pick("Domain (blacklist hit)", "Домен (чёрный список)"),
			lang.pick("Malware domain blacklist hit", "Попадание в чёрный список доменов")
	}
	if item.Kind == "email" {
		return lang.pick("Email address", "Email-адрес"),
			lang.pick("Hardcoded email address; recipients and usage require separate evidence.", "Email-адрес из кода; получатели и использование требуют отдельной проверки.")
	}
	if item.Kind == "endpoint_url_template" {
		return lang.pick("URL template", "Шаблон URL"),
			lang.pick("Built in code from a selected host and decoded constants.", "Собирается в коде из выбранного хоста и декодированных констант.")
	}
	if item.Kind == "endpoint_config_candidate" {
		return lang.pick("Configuration candidate", "Кандидат из конфигурации"),
			lang.pick("Decoded host and port. Selected URL unverified.", "Декодированные хост и порт. Выбранный URL не подтверждён.")
	}
	if brand, ok := strings.CutPrefix(item.Role, "Possible lookalike of "); ok {
		return item.Kind, lang.pick("Possible lookalike of ", "Возможно, имитация ") + brand
	}
	switch item.Role {
	case "":
		return item.Kind, "—"
	case "Decoy / Lure Target":
		return item.Kind, lang.pick(item.Role, "Цель приманки / WebView")
	case "C2 / Exfil candidate":
		return item.Kind, lang.pick(item.Role, "Кандидат C2 / отправка данных")
	case "Store / Reference":
		return item.Kind, lang.pick(item.Role, "Магазин / справочная ссылка")
	case "Google connectivity-check service":
		return item.Kind, lang.pick(item.Role, "Сервис проверки соединения Google")
	case "Google web service":
		return item.Kind, lang.pick(item.Role, "Веб-сервис Google")
	case "Google Ads service":
		return item.Kind, lang.pick(item.Role, "Сервис Google Ads")
	case networkrefs.IMAServiceReferenceRole:
		return item.Kind, lang.pick(item.Role, "Сервис Google IMA SDK")
	case networkrefs.LocalEmulatorAddressRole:
		return item.Kind, lang.pick(item.Role, "Локальный адрес / адрес эмулятора")
	case networkrefs.ExternalIPLookupRole:
		return item.Kind, lang.pick(item.Role, "Определение внешнего IP-адреса")
	case networkrefs.PublicDNSResolverReferenceRole:
		return item.Kind, lang.pick(item.Role, "Адрес публичного DNS-резолвера")
	case networkrefs.SDKDocumentationReferenceRole:
		return item.Kind, lang.pick(item.Role, "Документация / диагностика SDK")
	case networkrefs.FirebaseDynamicLinkRole:
		return item.Kind, lang.pick(item.Role, "Ссылка Firebase Dynamic Links")
	case networkrefs.NetworkBaseReferenceRole:
		return item.Kind, lang.pick(item.Role, "Адрес сети / константа, похожая на версию")
	case "Local address reference":
		return item.Kind, lang.pick(item.Role, "Локальный адрес / адрес туннеля")
	case "Static asset reference":
		return item.Kind, lang.pick(item.Role, "Ссылка на статический ресурс")
	case "Generic web reference":
		return item.Kind, lang.pick(item.Role, "Справочная веб-ссылка; назначение не подтверждено")
	case "Web reference from configuration":
		return item.Kind, lang.pick(item.Role, "Веб-ссылка из конфигурации; использование не проверено")
	case "Configuration endpoint candidate":
		return item.Kind, lang.pick(item.Role, "Кандидат канала связи из конфигурации")
	case "Multiple references; transport use unresolved":
		return item.Kind, lang.pick(item.Role, "Несколько контекстов; использование для связи не установлено")
	}
	return item.Kind, item.Role
}
