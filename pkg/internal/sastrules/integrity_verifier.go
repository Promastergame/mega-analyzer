package sastrules

import (
	"bytes"
	"regexp"
	"strings"
)

const integrityVerifierRuleID = "dex_integrity_verifier_tamper"

var (
	verifierMethod = regexp.MustCompile(`(?i)^(?:(?:verify|validate|check|enforce)(?:(?:app|apk|package|google)?signature|(?:signing)?certificate|(?:play)?integrity|signer)|is(?:(?:app|apk|package|google)?signaturevalid|googlepublicsignedpackage|packagegooglesigned|uidgooglesigned|certificatetrusted))\([^)]*\)([ZV])$`)
	verifierTrue   = regexp.MustCompile(`^const(?:/4|/16)?\s+([vp][0-9]+),\s*(?:0x0*1|1)$`)
)

// integrityVerifierStub requires a complete, explicitly named verifier method.
// API references elsewhere in a class do not qualify an unrelated method as a
// verifier. Signature-replacement proxies have their own independent rules.
func integrityVerifierStub(data []byte, file string) []int {
	if !strings.HasSuffix(strings.ToLower(file), ".smali") {
		return nil
	}
	var instructions [2]string
	var start, end, count int
	var ret byte
	for offset := 0; offset < len(data); {
		raw, _, _ := bytes.Cut(data[offset:], []byte{'\n'})
		lineStart := offset
		offset += len(raw) + 1
		line := strings.TrimSpace(string(raw))
		if rest, ok := strings.CutPrefix(line, ".method"); ok && len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
			ret, count = 0, 0
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				if decl := verifierMethod.FindStringSubmatch(fields[len(fields)-1]); decl != nil {
					ret = decl[1][0]
				}
			}
			continue
		}
		if ret == 0 {
			continue
		}
		if line == ".end method" {
			if ret == 'V' && count == 1 && instructions[0] == "return-void" {
				return []int{start, end}
			}
			if ret == 'Z' && count == 2 {
				reg := verifierTrue.FindStringSubmatch(instructions[0])
				words := strings.Fields(instructions[1])
				if reg != nil && len(words) == 2 && words[0] == "return" && words[1] == reg[1] {
					return []int{start, end}
				}
			}
			ret = 0
			continue
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if verifierDebugLine(line) {
			continue
		}
		if count == len(instructions) {
			ret = 0 // Additional instructions or control flow: no trivial stub.
			continue
		}
		if count == 0 {
			start = lineStart
		}
		end = lineStart + len(raw)
		instructions[count] = line
		count++
	}
	return nil
}

func verifierDebugLine(line string) bool {
	if line == "" || line == "nop" || line == ".prologue" || line == ".epilogue" || line == ".end param" {
		return true
	}
	for _, prefix := range []string{".registers ", ".locals ", ".param ", ".line ", ".local ", ".end local ", ".restart local "} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}
