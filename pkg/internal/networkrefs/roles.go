package networkrefs

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/types"
)

// HostRole describes bounded static URL use, not observed traffic.
type HostRole struct {
	Role     string
	Evidence []string
}

// mergeHostRoles treats the rendered multiple-context label as a set of exact
// roles. Preserved references can already contain several contexts, so wrapping
// their label again would add another prefix and duplicate individual roles.
func mergeHostRoles(current, incoming HostRole) HostRole {
	var contexts []string
	for _, group := range []string{current.Role, incoming.Role} {
		for _, context := range strings.Split(group, ";") {
			context = strings.TrimSpace(context)
			for strings.HasPrefix(context, "Multiple contexts:") {
				context = strings.TrimSpace(strings.TrimPrefix(context, "Multiple contexts:"))
			}
			if context != "" && !slices.Contains(contexts, context) {
				contexts = append(contexts, context)
			}
		}
	}
	current.Role = strings.Join(contexts, "; ")
	if len(contexts) > 1 {
		current.Role = "Multiple contexts: " + current.Role
	}
	for _, evidence := range incoming.Evidence {
		if !slices.Contains(current.Evidence, evidence) {
			current.Evidence = append(current.Evidence, evidence)
		}
	}
	return current
}

// PreserveHostRoles retains the small URL-use facts needed by reporters before
// the CLI releases method bodies. Constants alone cannot distinguish a WebView
// lure from a request endpoint, so recomputing from a compact result loses that
// distinction. This is idempotent and keeps the original URL and source line.
func PreserveHostRoles(r *types.AnalysisResult) {
	roles := BuildHostRoleIndex(r)
	if r == nil || len(roles) == 0 {
		return
	}
	for _, path := range sortedReportPaths(r) {
		file := r.Files[path]
		if file == nil || file.SmaliClass == nil || file.IsLibrary && !file.IsAppCode {
			continue
		}
		seen := map[string]bool{}
		for _, ref := range file.NetworkReferences {
			if len(ref.RoleEvidence) > 0 {
				seen[ref.URL] = true
			}
		}
		add := func(value string, line int) {
			for _, value := range LiteralURLs(value) {
				u, err := url.Parse(value)
				if err != nil || seen[value] {
					continue
				}
				role := roles[strings.ToLower(u.Hostname())]
				if role.Role == "" || len(role.Evidence) == 0 {
					continue
				}
				seen[value] = true
				file.NetworkReferences = append(file.NetworkReferences, types.NetworkReference{
					URL: value, Line: line, Source: "Static URL argument context",
					Role: role.Role, RoleEvidence: slices.Clone(role.Evidence),
				})
			}
		}
		for _, method := range file.SmaliClass.Methods {
			for _, literal := range method.StringConsts {
				add(literal.Value, literal.Line)
			}
		}
		for _, field := range file.SmaliClass.Fields {
			add(strings.Trim(field.Value, `"`), field.Line)
		}
	}
}

func storeHost(host string) bool {
	return host == "play.google.com" || host == "rustore.ru" || strings.HasSuffix(host, ".rustore.ru")
}
func lureHost(host string) bool {
	return strings.Contains(host, ".gov.") || strings.HasSuffix(host, ".gov") || host == "news.google.com" || host == "justwatch.com" || strings.HasSuffix(host, ".justwatch.com")
}

var roleInvoke = regexp.MustCompile(`^invoke-\S+\s+\{([^}]*)\},\s*(L[^;]+;->\S+)`)
var roleConst = regexp.MustCompile(`^const-string(?:/jumbo)?\s+([vp]\d+),\s*(".*")$`)

// A bounded register walk supplies contextual roles, never a proven malware
// flow. Only URL arguments are classified; unrelated literals are excluded.
// String-returning helpers are expanded three levels within a DEX scope.
func BuildHostRoleIndex(r *types.AnalysisResult) map[string]HostRole {
	out := map[string]HostRole{}
	if r == nil {
		return out
	}
	for _, path := range sortedReportPaths(r) {
		file := r.Files[path]
		if file == nil {
			continue
		}
		for _, ref := range file.NetworkReferences {
			if ref.Role == "" || len(ref.RoleEvidence) == 0 {
				continue
			}
			u, err := url.Parse(ref.URL)
			if strings.HasPrefix(ref.Source, "network-security-config/") && (IsURLHostname(ref.URL) || net.ParseIP(ref.URL) != nil) {
				host := strings.ToLower(ref.URL)
				out[host] = mergeHostRoles(out[host], HostRole{Role: ref.Role, Evidence: ref.RoleEvidence})
				continue
			}
			if err != nil || u.Hostname() == "" {
				continue
			}
			host := strings.ToLower(u.Hostname())
			out[host] = mergeHostRoles(out[host], HostRole{Role: ref.Role, Evidence: ref.RoleEvidence})
		}
	}
	type method struct {
		path, scope, sig string
		m                *types.SmaliMethod
	}
	var methods []method
	for _, path := range sortedReportPaths(r) {
		f := r.Files[path]
		if f == nil || f.SmaliClass == nil || f.IsLibrary && !f.IsAppCode {
			continue
		}
		class := f.SmaliClass.Name
		if !strings.HasPrefix(class, "L") || !strings.HasSuffix(class, ";") {
			class = "L" + strings.ReplaceAll(class, ".", "/") + ";"
		}
		for i := range f.SmaliClass.Methods {
			m := &f.SmaliClass.Methods[i]
			body := strings.Join(m.Body, "\n")
			if m.ReturnType == "Ljava/lang/String;" || strings.Contains(body, "Landroid/webkit/WebView;->loadUrl(") || strings.Contains(body, "Lokhttp3/Request$Builder;->url(") || strings.Contains(body, "Lretrofit2/Retrofit$Builder;->baseUrl(") {
				methods = append(methods, method{path, f.Hash, m.FullSignature(class), m})
			}
			for _, c := range m.StringConsts {
				if u, err := url.Parse(c.Value); err == nil && storeHost(strings.ToLower(u.Hostname())) {
					host := strings.ToLower(u.Hostname())
					role := out[host]
					if role.Role == "" {
						role.Role = "Store / Reference"
					}
					proof := fmt.Sprintf("%s:%d", strings.ReplaceAll(path, `\`, "/"), c.Line)
					if !slices.Contains(role.Evidence, proof) {
						role.Evidence = append(role.Evidence, proof)
					}
					out[host] = role
				}
			}
		}
	}
	summaries := map[string][]string{}
	union := func(groups ...[]string) []string {
		var values []string
		for _, group := range groups {
			for _, x := range group {
				if !slices.Contains(values, x) {
					values = append(values, x)
				}
			}
		}
		return values
	}
	for pass := 0; pass < 4; pass++ {
		for _, md := range methods {
			body := strings.ToLower(strings.Join(md.m.Body, "\n"))
			transport := strings.Contains(body, ";->post(") || strings.Contains(body, "x-signature") || strings.Contains(body, ";->newwebsocket(") || strings.Contains(body, "websocket;->send(")
			regs := map[string][]string{}
			var pending, returned []string
			for _, raw := range md.m.Body {
				line := strings.TrimSpace(raw)
				if match := roleConst.FindStringSubmatch(line); match != nil {
					regs[match[1]] = nil
					if value, err := strconv.Unquote(match[2]); err == nil {
						if u, err := url.Parse(value); err == nil && u.Hostname() != "" {
							regs[match[1]] = []string{strings.ToLower(u.Hostname())}
						}
					}
					continue
				}
				fields := strings.Fields(strings.ReplaceAll(line, ",", " "))
				if len(fields) == 0 {
					continue
				}
				op := fields[0]
				if strings.HasPrefix(op, "move-result") && len(fields) > 1 {
					regs[fields[1]] = pending
					pending = nil
					continue
				}
				if strings.HasPrefix(op, "move-object") && len(fields) > 2 {
					regs[fields[1]] = regs[fields[2]]
					continue
				}
				if op == "return-object" && len(fields) > 1 {
					returned = union(returned, regs[fields[1]])
					continue
				}
				if match := roleInvoke.FindStringSubmatch(line); match != nil {
					args := strings.Split(strings.ReplaceAll(match[1], " ", ""), ",")
					if strings.Contains(match[1], " .. ") {
						pending = nil
						continue
					}
					sig := match[2]
					pending = summaries[md.scope+"\x00"+sig]
					web := strings.HasPrefix(sig, "Landroid/webkit/WebView;->loadUrl(")
					endpoint := strings.HasPrefix(sig, "Lokhttp3/Request$Builder;->url(") || strings.HasPrefix(sig, "Lretrofit2/Retrofit$Builder;->baseUrl(")
					if pass == 3 && (web || endpoint) && len(args) > 1 {
						for _, host := range regs[args[1]] {
							role := ""
							switch {
							case endpoint && transport:
								role = "C2 / Exfil candidate"
							case storeHost(host):
								role = "Store / Reference"
							case web && lureHost(host):
								role = "Decoy / Lure Target"
							case endpoint:
								role = "Network endpoint"
							}
							if role == "" {
								continue
							}
							proof := fmt.Sprintf("%s:%d · %s → %s (bounded static URL context; runtime request unverified)", strings.ReplaceAll(md.path, `\`, "/"), md.m.LineStart, md.m.Name, sig)
							out[host] = mergeHostRoles(out[host], HostRole{Role: role, Evidence: []string{proof}})
						}
					}
					propagate := strings.HasPrefix(sig, "Ljava/lang/String;") || strings.HasPrefix(sig, "Ljava/lang/StringBuilder;") || strings.HasPrefix(sig, "Lkotlin/text/") || strings.HasPrefix(sig, "Landroid/content/SharedPreferences;->getString(") || endpoint
					if propagate {
						for _, arg := range args {
							pending = union(pending, regs[arg])
						}
					}
					if strings.HasPrefix(sig, "Ljava/lang/StringBuilder;->append(") && len(args) > 0 {
						regs[args[0]] = pending
					}
					continue
				}
				if len(fields) > 1 && (strings.HasPrefix(op, "const") || strings.HasPrefix(op, "new-") || strings.HasPrefix(op, "iget") || strings.HasPrefix(op, "sget") || strings.HasPrefix(op, "aget")) {
					regs[fields[1]] = nil
				}
			}
			if md.m.ReturnType == "Ljava/lang/String;" {
				summaries[md.scope+"\x00"+md.sig] = returned
			}
		}
	}
	return out
}

func sortedReportPaths(r *types.AnalysisResult) []string {
	paths := make([]string, 0, len(r.Files))
	for path := range r.Files {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	return paths
}
