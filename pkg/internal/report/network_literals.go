package report

import (
	"net"
	"net/url"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

// safeNetworkEndpoint keeps exact transport/path attribution while stripping
// query values, fragments and userinfo from public report and IOC output.
func safeNetworkEndpoint(value string) string {
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "ws", "wss":
	default:
		return ""
	}
	u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
	return u.String()
}

type literalNetworkReference struct {
	value     string
	line      int
	recovered bool
}

func literalNetworkReferences(file *types.FileAnalysis) []literalNetworkReference {
	if networkrefs.IsCompressionDictionaryPath(file.Path) {
		return nil
	}
	var refs []literalNetworkReference
	add := func(value string, line int, recovered, policyDomain bool) {
		for _, candidate := range networkrefs.LiteralURLs(value) {
			refs = append(refs, literalNetworkReference{candidate, line, recovered})
		}
		// Bare decoded domains are useful configuration evidence; ordinary
		// dotted code identifiers are not scanned as domains.
		bare := strings.TrimSpace(value)
		if net.ParseIP(bare) != nil || literalHostPort(bare) || recovered && networkrefs.IsRecoveredHostname(bare) || policyDomain && networkrefs.IsURLHostname(bare) {
			refs = append(refs, literalNetworkReference{bare, line, recovered})
		}
	}
	for _, ref := range file.NetworkReferences {
		add(ref.URL, ref.Line, ref.Recovered, strings.HasPrefix(ref.Source, "network-security-config/"))
	}
	for _, value := range file.RecoveredStrings {
		add(value, 0, true, false)
	}
	if file.SmaliClass != nil {
		for _, method := range file.SmaliClass.Methods {
			for _, literal := range method.StringConsts {
				add(literal.Value, literal.Line, false, false)
			}
		}
		for _, field := range file.SmaliClass.Fields {
			add(strings.Trim(field.Value, `"`), field.Line, false, false)
		}
	}
	return refs
}

// An exact host:port literal is endpoint context even without a URL scheme.
// Validate both parts before forwarding it; arbitrary colon-separated text,
// malformed ports and unbracketed IPv6 must not become network indicators.
func literalHostPort(value string) bool {
	host, port, err := net.SplitHostPort(value)
	if err != nil || net.ParseIP(host) == nil && !networkrefs.IsURLHostname(host) {
		return false
	}
	number, err := strconv.ParseUint(port, 10, 16)
	return err == nil && number > 0
}

func hasNetworkPolicyDomainReference(file *types.FileAnalysis, host string) bool {
	if file == nil || !networkrefs.IsURLHostname(host) {
		return false
	}
	for _, ref := range file.NetworkReferences {
		if strings.HasPrefix(ref.Source, "network-security-config/") && strings.EqualFold(strings.TrimSuffix(ref.URL, "."), host) {
			return true
		}
	}
	return false
}
