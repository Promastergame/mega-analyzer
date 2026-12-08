package pipeline

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"fmt"
	"iter"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

const nativeNetworkStringRule = "native.network.rodata_reference"

func inspectELFReadOnlyData(content []byte, analysis *types.FileAnalysis) {
	inspectSharedObjectFormat(content, analysis)
	inspectNativeContext(content, analysis)
	if !bytes.HasPrefix(content, []byte(elf.ELFMAG)) {
		return
	}
	binary, err := elf.NewFile(bytes.NewReader(content))
	if err != nil {
		return
	}
	defer binary.Close()
	seen := make(map[string]bool)
	inventory := newELFStringInventory(analysis)
	for _, section := range binary.Sections {
		if section.Type != elf.SHT_PROGBITS || section.Flags&(elf.SHF_WRITE|elf.SHF_COMPRESSED) != 0 ||
			(section.Name != ".rodata" && !strings.HasPrefix(section.Name, ".rodata.")) ||
			section.Offset > uint64(len(content)) || section.Size > uint64(len(content))-section.Offset {
			continue
		}
		data := content[section.Offset : section.Offset+section.Size]
		scanELFNetworkSection(data, section.Offset, section.Name, analysis, seen)
		inventory.scan(data, section.Offset, section.Name)
	}
	inventory.emitCapabilities()
}

func scanELFNetworkSection(data []byte, base uint64, section string, analysis *types.FileAnalysis, seen map[string]bool) {
	const maxNetworkStrings = 128
	for offset, raw := range elfCStringSpans(data, base) {
		if len(seen) >= maxNetworkStrings {
			break
		}
		if len(raw) < 4 || len(raw) > 4096 || bytes.IndexByte(raw, '.') < 0 && bytes.IndexByte(raw, ':') < 0 {
			continue
		}
		endpoint := elfNetworkAuthority(string(raw))
		if endpoint == "" || seen[endpoint] {
			continue
		}
		seen[endpoint] = true
		title := "Network address in an ELF read-only string"
		m := newMatch(types.CategoryNetworkEndpoint, analysis.Path, 0, title, endpoint, false)
		m.Severity, m.Score, m.EvidenceType = types.SeverityInfo, 0, "native_string"
		m.Metadata = map[string]string{"rule_id": nativeNetworkStringRule, "title": title, "finding_kind": "inventory",
			"elf_section": section, "file_offset": fmt.Sprintf("0x%x", offset)}
		m.Evidence = []finding.Evidence{finding.NewEvidence("native_string",
			fmt.Sprintf("%s string at file offset 0x%x", section, offset), endpoint, finding.Location{File: analysis.Path})}
		if strings.HasPrefix(string(raw), "http://") {
			m.Metadata["http_url_digest"] = fmt.Sprintf("%x", sha256.Sum256(raw))
		}
		m.Explanation = &finding.Explanation{Status: "observation", Summary: title,
			Limitations: []string{"A string establishes an address reference. Its role and any connection remain unverified."}}
		analysis.Matches = append(analysis.Matches, m)
	}
}

func elfCStringSpans(data []byte, base uint64) iter.Seq2[uint64, []byte] {
	return func(yield func(uint64, []byte) bool) {
		for start := 0; start < len(data); {
			end := bytes.IndexByte(data[start:], 0)
			if end < 0 || end > 0 && !yield(base+uint64(start), data[start:start+end]) {
				return
			}
			start += end + 1
		}
	}
}

func elfNetworkAuthority(raw string) string {
	// Some diagnostic strings begin with an explicit host:port and continue
	// with a message. A leading bare domain in prose is too ambiguous.
	if token, _, found := strings.Cut(raw, " "); found && strings.Contains(token, ":") {
		if strings.IndexFunc(raw, func(r rune) bool { return r < 0x20 || r > 0x7e }) >= 0 {
			return ""
		}
		raw = token
	}
	if !isPrintableASCII(raw) {
		return ""
	}
	switch raw {
	case "os.name", "user.name": // Java system property names also match the .name suffix.
		return ""
	}
	host, port := raw, ""
	switch {
	case strings.Contains(raw, "://"):
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return ""
		}
		host, port = u.Hostname(), u.Port()
	case net.ParseIP(raw) == nil:
		if h, p, err := net.SplitHostPort(raw); err == nil {
			host, port = h, p
		}
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
			return ""
		}
		host = ip.String()
	} else if !networkrefs.IsRecoveredHostname(host) {
		return ""
	}
	if port == "" {
		return host
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return ""
	}
	return net.JoinHostPort(host, strconv.FormatUint(number, 10))
}
