package networkrefs

import (
	_ "embed"
	"strings"
	"sync"
)

//go:embed public_suffix_list.dat
var publicSuffixList string

type suffixRule uint8

const (
	suffixExact suffixRule = 1 << iota
	suffixWildcard
	suffixException
	suffixPrivateExact
	suffixPrivateWildcard
	suffixPrivateException
)

var publicSuffixRules = sync.OnceValue(func() map[string]suffixRule {
	rules := make(map[string]suffixRule)
	private := false
	for line := range strings.SplitSeq(publicSuffixList, "\n") {
		line = strings.TrimSpace(line)
		if line == "// ===BEGIN PRIVATE DOMAINS===" {
			private = true
		}
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		rule := suffixExact
		switch {
		case strings.HasPrefix(line, "*."):
			rule, line = suffixWildcard, line[2:]
		case strings.HasPrefix(line, "!"):
			rule, line = suffixException, line[1:]
		}
		if private {
			switch rule {
			case suffixExact:
				rule = suffixPrivateExact
			case suffixWildcard:
				rule = suffixPrivateWildcard
			case suffixException:
				rule = suffixPrivateException
			}
		}
		if strings.IndexFunc(line, func(r rune) bool { return r >= 128 }) >= 0 {
			labels := strings.Split(line, ".")
			for i := range labels {
				labels[i] = suffixASCIILabel(labels[i])
			}
			line = strings.Join(labels, ".")
		}
		rules[line] |= rule
	}
	return rules
})

// icannRegistrableDomain applies the longest matching Public Suffix List
// rule. Private suffixes such as github.io disqualify a host from the
// brand-domain check.
func icannRegistrableDomain(host string) (domain, suffix string) {
	rules := publicSuffixRules()
	previous, current := -1, 0
	matched := false
	for {
		tail := host[current:]
		dot := strings.IndexByte(tail, '.')
		rule := rules[tail]
		var wildcard suffixRule
		if dot >= 0 {
			wildcard = rules[tail[dot+1:]]
			if rule&suffixPrivateException != 0 {
				return "", ""
			}
			if rule&suffixException != 0 {
				return tail, tail[dot+1:]
			}
		}
		if !matched {
			private := rule&suffixPrivateExact != 0 || wildcard&suffixPrivateWildcard != 0
			public := rule&suffixExact != 0 || wildcard&suffixWildcard != 0
			if private || public {
				matched = true
				if !private && previous >= 0 {
					domain, suffix = host[previous:], tail
				}
			}
		}
		if dot < 0 {
			return domain, suffix
		}
		previous, current = current, current+dot+1
	}
}

// suffixASCIILabel encodes the PSL's canonical Unicode labels as DNS A-labels
// using the RFC 3492 Punycode constants. Scan inputs are already ASCII.
func suffixASCIILabel(label string) string {
	basic := 0
	var encoded strings.Builder
	for _, r := range label {
		if r < 128 {
			encoded.WriteByte(byte(r))
			basic++
		}
	}
	if basic == len(label) {
		return label
	}
	if basic > 0 {
		encoded.WriteByte('-')
	}
	points := []rune(label)
	n, delta, bias := 128, 0, 72
	for handled := basic; handled < len(points); {
		next := 0x110000
		for _, point := range points {
			if value := int(point); value >= n {
				next = min(next, value)
			}
		}
		delta += (next - n) * (handled + 1)
		n = next
		for _, point := range points {
			value := int(point)
			if value < n {
				delta++
			}
			if value != n {
				continue
			}
			const digits = "abcdefghijklmnopqrstuvwxyz0123456789"
			q := delta
			for k := 36; ; k += 36 {
				threshold := max(1, min(26, k-bias))
				if q < threshold {
					break
				}
				encoded.WriteByte(digits[threshold+(q-threshold)%(36-threshold)])
				q = (q - threshold) / (36 - threshold)
			}
			encoded.WriteByte(digits[q])
			bias = adaptPunycodeBias(delta, handled+1, handled == basic)
			delta = 0
			handled++
		}
		delta++
		n++
	}
	return "xn--" + encoded.String()
}

func adaptPunycodeBias(delta, points int, first bool) int {
	if first {
		delta /= 700
	} else {
		delta /= 2
	}
	delta += delta / points
	k := 0
	for delta > 455 {
		delta /= 35
		k += 36
	}
	return k + 36*delta/(delta+38)
}
