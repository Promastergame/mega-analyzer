package pipeline

import (
	"regexp"
	"strings"
)

// A class/field reference is inventory. A vulnerability requires the known
// permissive verifier to reach the actual verifier argument of a TLS setter.
// This bounded tracker proves local fallthrough flows and clears provenance
// at control transfers and unknown writes instead of combining separate paths.
// A shared label may have both permissive and safe incoming paths: the known
// permissive fallthrough path still establishes an insecure configuration option.
func detectSmaliHostnameInstallation(body []string, offset int) []tlsIssue {
	type verifier struct {
		origin      string
		initialized bool
	}
	registers := map[string]*verifier{}
	var issues []tlsIssue
	for _, raw := range body {
		lineOffset := offset
		offset += len(raw) + 1
		line := strings.ToLower(strings.TrimSpace(strings.SplitN(raw, "#", 2)[0]))
		if line == "" || strings.HasPrefix(line, ".") || strings.HasPrefix(line, ":") {
			continue
		}
		fields := strings.Fields(strings.ReplaceAll(line, ",", " "))
		if strings.HasPrefix(line, "if-") || strings.HasPrefix(line, "goto") ||
			strings.HasPrefix(line, "packed-switch") || strings.HasPrefix(line, "sparse-switch") ||
			strings.HasPrefix(line, "return") || strings.HasPrefix(line, "throw") {
			clear(registers)
			continue
		}
		if len(fields) >= 3 && fields[0] == "new-instance" {
			delete(registers, fields[1])
			if fields[2] == "lorg/apache/http/conn/ssl/allowallhostnameverifier;" {
				registers[fields[1]] = &verifier{origin: "org.apache.http.conn.ssl.AllowAllHostnameVerifier"}
			}
			continue
		}
		if len(fields) >= 3 && strings.HasPrefix(fields[0], "move-object") {
			registers[fields[1]] = registers[fields[2]]
			continue
		}
		if len(fields) >= 3 && fields[0] == "sget-object" {
			delete(registers, fields[1])
			if strings.HasPrefix(fields[2], "lorg/apache/http/conn/ssl/sslsocketfactory;->allow_all_hostname_verifier:") {
				registers[fields[1]] = &verifier{origin: "SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER", initialized: true}
			}
			continue
		}
		if strings.HasPrefix(line, "invoke-") {
			open, close := strings.IndexByte(line, '{'), strings.IndexByte(line, '}')
			if open < 0 || close <= open {
				continue
			}
			args := expandRegisterRange(line[open+1 : close])
			target := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line[close+1:]), ","))
			if target == "lorg/apache/http/conn/ssl/allowallhostnameverifier;-><init>()v" && len(args) == 1 {
				if value := registers[args[0]]; value != nil {
					value.initialized = true
				}
				continue
			}
			global := target == "ljavax/net/ssl/httpsurlconnection;->setdefaulthostnameverifier(ljavax/net/ssl/hostnameverifier;)v" && strings.HasPrefix(fields[0], "invoke-static")
			local := target == "ljavax/net/ssl/httpsurlconnection;->sethostnameverifier(ljavax/net/ssl/hostnameverifier;)v" ||
				target == "lorg/apache/http/conn/ssl/sslsocketfactory;->sethostnameverifier(lorg/apache/http/conn/ssl/x509hostnameverifier;)v" ||
				target == "lokhttp3/okhttpclient$builder;->hostnameverifier(ljavax/net/ssl/hostnameverifier;)lokhttp3/okhttpclient$builder;"
			argIndex := 1
			if global {
				argIndex = 0
			}
			if (!global && !local) || len(args) <= argIndex {
				continue
			}
			value := registers[args[argIndex]]
			if value == nil || !value.initialized {
				continue
			}
			description := "A permissive hostname verifier is installed on a TLS client; hostname validation is disabled (CWE-295)"
			rule := "network.tls.allow_all_hostname_verifier"
			if global {
				description = "HttpsURLConnection.setDefaultHostnameVerifier installs an allow-all verifier process-wide; TLS hostname validation is disabled for connections using this default (CWE-295)"
				rule = "network.tls.global_allow_all_hostname_verifier"
			}
			issues = append(issues, tlsIssue{offset: lineOffset, ruleID: rule, description: description,
				evidence: value.origin + " -> " + target, critical: true, confidence: .99})
			continue
		}
		// These instructions do not write the first register operand.
		if strings.HasPrefix(line, "check-cast") || strings.HasPrefix(line, "iput") || strings.HasPrefix(line, "sput") ||
			strings.HasPrefix(line, "aput") || strings.HasPrefix(line, "monitor-") || line == "nop" {
			continue
		}
		if len(fields) >= 2 {
			delete(registers, fields[1])
		}
	}
	return issues
}

var sourceAllowAllInstallationRE = regexp.MustCompile(`(?i)\b(setDefaultHostnameVerifier|setHostnameVerifier|hostnameVerifier)\s*\(\s*(?:new\s+(?:[\w$]+\.)*AllowAllHostnameVerifier\s*\(\s*\)|(?:[\w$]+\.)*ALLOW_ALL_HOSTNAME_VERIFIER)\s*\)`)
var sourceNonCodeTLSRE = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\r\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'`)

func detectSourceHostnameInstallation(content []byte) []tlsIssue {
	// Preserve offsets while masking comments, so evidence points at the call.
	clean := append([]byte(nil), content...)
	for _, span := range sourceNonCodeTLSRE.FindAllIndex(content, -1) {
		for i := span[0]; i < span[1]; i++ {
			if clean[i] != '\n' && clean[i] != '\r' {
				clean[i] = ' '
			}
		}
	}
	var issues []tlsIssue
	for _, span := range sourceAllowAllInstallationRE.FindAllSubmatchIndex(clean, -1) {
		global := strings.EqualFold(string(clean[span[2]:span[3]]), "setDefaultHostnameVerifier")
		rule, description := "network.tls.allow_all_hostname_verifier", "An allow-all hostname verifier is installed on a TLS client (CWE-295)"
		if global {
			rule, description = "network.tls.global_allow_all_hostname_verifier", "An allow-all hostname verifier is installed as the process-wide HttpsURLConnection default (CWE-295)"
		}
		issues = append(issues, tlsIssue{offset: span[0], ruleID: rule, description: description,
			evidence: string(content[span[0]:span[1]]), critical: true, confidence: .99})
	}
	return issues
}
