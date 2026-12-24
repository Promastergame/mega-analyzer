package pipeline

import (
	"bytes"
	"fmt"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

const (
	nativeProxyRule     = "native.rodata.proxy_websocket_markers"
	nativeTLSHostRule   = "native.rodata.tls_hostname_markers"
	nativeInstallerRule = "native.rodata.package_installer_markers"
)

// Each required group contributes at least one marker. Multiple signals must
// come from the same ELF member. Optional markers provide more local context.
type elfCapability struct {
	rule, title, limitation string
	required                [][]string
	optional                []string
}

var elfCapabilities = []elfCapability{
	{
		rule: nativeProxyRule, title: "Proxy and WebSocket markers in the same ELF",
		limitation: "The strings identify proxy, transport and queue concepts. Their call relationships, traffic and operator remain unverified.",
		required: [][]string{{"ProxyReactor"}, {"TCPProxy", "UDPProxy"},
			{"WebSocket heartbeat timeout", "connecting websocket"},
			{"Proxy send queue full", "Configuration: maxProxyCount=", "PROXY_CHANNEL"}},
		optional: []string{"UDP proxy started for ", "onNetworkLost: all networks unavailable, closing proxy connections"},
	},
	{
		rule: nativeTLSHostRule, title: "TLS socket and hostname API references in the same ELF",
		limitation: "The references do not establish a direct-IP connection, the selected TLS hostname or filtering evasion.",
		required:   [][]string{{"android/net/SSLCertificateSocketFactory"}, {"setHostname"}, {"createSocket"}},
	},
	{
		rule: "native.rodata.device_profile_markers", title: "Device profiling and interface address references",
		limitation: "These paths can support diagnostics. File reads, Android permission bypass and transmission remain unverified.",
		required: [][]string{{"/sys/class/net/eth0/address", "/sys/class/net/wlan0/address"},
			{"/proc/cpuinfo", "/proc/meminfo"}, {"getCpuMd5", "collectCpuInfo"}},
		optional: []string{"/proc/self/stat", "/proc/uptime"},
	},
	{
		rule: "native.rodata.legacy_android_id_marker", title: "Known legacy Android ID and device-check marker",
		limitation: "This historically shared ID also occurred on real devices. The two strings leave the actual comparison and any emulator verdict unverified.",
		required:   [][]string{{"BAD_ANDROID_ID"}, {"9774d56d682e549c"}},
	},
	{
		rule: "native.rodata.environment_checks", title: "Sandbox and VPN environment check markers",
		limitation: "Diagnostic and method-name strings do not establish execution of a check or its effect on program behavior.",
		required: [][]string{{"sandbox detected, skip", "sandbox detected, skip main process plugins"},
			{"isVpnActive", "is_vpn_active"}},
	},
	{
		rule: "native.rodata.root_path_references", title: "Additional local root-tool path references",
		limitation: "These path strings do not establish root access or command execution.",
		required:   [][]string{{"/data/local/su", "/data/local/bin/su", "/data/local/xbin/su"}},
	},
	{
		rule: "native.rodata.process_log_markers", title: "Process inspection and Logcat collection markers",
		limitation: "The strings do not identify a command invocation, access to logs from other apps, or transfer of log data.",
		required: [][]string{{"collectAppProcessLogs"}, {"Failed to collect logcat logs"},
			{"getRunningAppProcesses", "java/lang/ProcessBuilder"}},
	},
	{
		rule: "native.rodata.reflective_plugin_markers", title: "Reflective plugin entry-point markers",
		limitation: "Co-present strings do not establish that a class came from an external payload or that its entry point was invoked.",
		required:   [][]string{{"loadClass"}, {"getDeclaredMethod"}, {"setAccessible"}, {"invokeStaticEntry"}},
	},
	{
		rule: nativeInstallerRule, title: "Package installer and silent-install markers",
		limitation: "The strings do not establish a reachable installer session, a granted privilege or an actual installation.",
		required:   [][]string{{"silentInstall"}, {"android/content/pm/PackageInstaller$Session", "Landroid/content/pm/PackageInstaller$Session;"}},
		optional:   []string{"verifyDSA"},
	},
}

var elfExactMarkers = func() map[string]struct{} {
	out := make(map[string]struct{})
	for _, rule := range elfCapabilities {
		for _, group := range rule.required {
			for _, term := range group {
				out[term] = struct{}{}
			}
		}
		for _, term := range rule.optional {
			out[term] = struct{}{}
		}
	}
	return out
}()

type elfStringInventory struct {
	analysis  *types.FileAnalysis
	markers   map[string]finding.Evidence
	publicDER map[string]bool
}

func newELFStringInventory(analysis *types.FileAnalysis) *elfStringInventory {
	return &elfStringInventory{analysis: analysis, markers: make(map[string]finding.Evidence), publicDER: make(map[string]bool)}
}

func (i *elfStringInventory) scan(data []byte, base uint64, section string) {
	location := finding.Location{File: i.analysis.Path}
	for offset, raw := range elfCStringSpans(data, base) {
		marker := ""
		if len(raw) <= 128 {
			if _, found := elfExactMarkers[string(raw)]; found {
				marker = string(raw)
			}
		}
		if marker == "" && bytes.HasPrefix(raw, []byte("Proxy send queue full")) {
			marker = "Proxy send queue full"
		}
		if marker != "" {
			if _, found := i.markers[marker]; !found {
				i.markers[marker] = finding.NewEvidence("native_rodata_marker", elfStringOffset(section, offset), marker, location)
			}
		}
		i.inspectPublicDER(raw, section, offset, location)
	}
}

func elfStringOffset(section string, offset uint64) string {
	return fmt.Sprintf("%s at file offset 0x%x", section, offset)
}

func (i *elfStringInventory) emitCapabilities() {
	for _, rule := range elfCapabilities {
		var evidence []finding.Evidence
		for _, group := range rule.required {
			before := len(evidence)
			evidence = appendMarkerEvidence(evidence, group, i.markers)
			if len(evidence) == before {
				evidence = nil
				break
			}
		}
		if len(evidence) == 0 {
			continue
		}
		evidence = appendMarkerEvidence(evidence, rule.optional, i.markers)
		i.addObservation(rule.rule, rule.title, rule.title, rule.limitation, evidence)
	}
}

func appendMarkerEvidence(evidence []finding.Evidence, terms []string, markers map[string]finding.Evidence) []finding.Evidence {
	for _, term := range terms {
		if marker, ok := markers[term]; ok {
			evidence = append(evidence, marker)
		}
	}
	return evidence
}

func (i *elfStringInventory) addObservation(rule, title, identity, limitation string, evidence []finding.Evidence) {
	m := newMatch(types.CategorySecurity, i.analysis.Path, 0, title, identity, false)
	m.Severity, m.Score, m.EvidenceType = types.SeverityInfo, 0, evidence[0].Type
	m.Metadata = map[string]string{"rule_id": rule, "title": title, "finding_kind": "inventory"}
	m.Evidence = evidence
	m.Explanation = &finding.Explanation{Status: "observation", Summary: title, Limitations: []string{limitation}}
	i.analysis.Matches = append(i.analysis.Matches, m)
}
