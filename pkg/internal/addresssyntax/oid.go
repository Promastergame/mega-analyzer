// Package addresssyntax provides address-literal checks without analysis types.
package addresssyntax

import (
	"bytes"
	"regexp"
	"strings"
)

// IsOIDLiteral recognizes common certificate OID arcs that also have the shape
// of an IPv4 address. This is deliberately not a blanket 1.* or 2.* exclusion.
// Callers must retain explicit URL/host:port evidence for the same value.
func IsOIDLiteral(value string) bool {
	for _, prefix := range []string{"2.5.4.", "2.5.29.", "1.3.14.", "1.3.36.", "1.3.132."} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

// IsOIDReference rejects a quad cut out of a longer dotted number or a known
// certificate OID. Explicit address syntax takes precedence over OID shape.
func IsOIDReference(data []byte, start, end int) bool {
	if start < 0 || end <= start || end > len(data) {
		return false
	}
	if start > 0 && (digit(data[start-1]) || data[start-1] == '.' && start > 1 && digit(data[start-2])) {
		return true
	}
	if end+1 < len(data) && data[end] == '.' && digit(data[end+1]) {
		return true
	}
	if end+1 < len(data) && data[end] == ':' && digit(data[end+1]) {
		return false
	}
	for _, scheme := range []string{"http://", "https://", "ws://", "wss://", "tcp://", "udp://", "ftp://"} {
		if start >= len(scheme) && bytes.EqualFold(data[start-len(scheme):start], []byte(scheme)) {
			return false
		}
	}
	return IsOIDLiteral(string(data[start:end])) || smaliOIDBranchReference(data, start, end)
}

var oidConstString = regexp.MustCompile(`^const-string(?:/jumbo)?\s+([vp][0-9]+),\s*"([0-9]+(?:\.[0-9]+)+)"\s*$`)
var oidBranchCall = regexp.MustCompile(`^invoke-virtual\s+\{([vp][0-9]+),\s*([vp][0-9]+)\},\s*(L[^;\s]+;)->branch\(Ljava/lang/String;\)(L[^;\s]+;)\s*$`)
var oidConstructorCall = regexp.MustCompile(`^invoke-direct\s+\{[vp][0-9]+,\s*([vp][0-9]+)\},\s*(L[^;\s]+;)-><init>\(Ljava/lang/String;\)V\s*$`)

// OID implementations can be renamed by R8 while their branch method remains
// visible. Require the candidate's exact const-string register to feed a
// self-typed branch(String), and the same type to have been constructed from a
// registered OID root in this method. Adjacent string-pool entries alone never
// establish OID semantics, and an unrelated endpoint in the class is retained.
func smaliOIDBranchReference(data []byte, start, end int) bool {
	lineStart := bytes.LastIndexByte(data[:start], '\n') + 1
	lineEnd := bytes.IndexByte(data[end:], '\n')
	if lineEnd < 0 {
		lineEnd = len(data)
	} else {
		lineEnd += end
	}
	literal := oidConstString.FindSubmatch(bytes.TrimSpace(data[lineStart:lineEnd]))
	if literal == nil || !bytes.Equal(literal[2], data[start:end]) {
		return false
	}
	next := oidNextInstruction(data[lineEnd:])
	call := oidBranchCall.FindSubmatch(next)
	if call == nil || !bytes.Equal(call[2], literal[1]) || !bytes.Equal(call[3], call[4]) {
		return false
	}
	methodStart := bytes.LastIndex(data[:lineStart], []byte(".method "))
	if methodStart < 0 || lineStart-methodStart > 64<<10 || bytes.Contains(data[methodStart:lineStart], []byte(".end method")) {
		return false
	}
	lines := bytes.Split(data[methodStart:lineStart], []byte{'\n'})
	for i, raw := range lines {
		root := oidConstString.FindSubmatch(bytes.TrimSpace(raw))
		if root == nil || !registeredOIDRoot(string(root[2])) {
			continue
		}
		for j := i + 1; j < len(lines); j++ {
			instruction := bytes.TrimSpace(lines[j])
			if len(instruction) == 0 || instruction[0] == '.' || instruction[0] == '#' {
				continue
			}
			init := oidConstructorCall.FindSubmatch(instruction)
			if init != nil && bytes.Equal(init[1], root[1]) && bytes.Equal(init[2], call[3]) {
				return true
			}
			break
		}
	}
	return false
}

func oidNextInstruction(data []byte) []byte {
	for _, raw := range bytes.SplitN(data, []byte{'\n'}, 10) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 || line[0] == '.' || line[0] == '#' {
			continue
		}
		return line
	}
	return nil
}

func registeredOIDRoot(value string) bool {
	for _, root := range []string{"0.4.0.", "1.2.", "1.3.", "2.5.", "2.16."} {
		if strings.HasPrefix(value, root) && strings.Count(value, ".") >= 3 {
			return true
		}
	}
	return false
}

func digit(c byte) bool { return c >= '0' && c <= '9' }
