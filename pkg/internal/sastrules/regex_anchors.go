package sastrules

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode/utf8"
)

const maxRuleAnchors = 64

// guaranteedRuleAnchors is a necessary OR condition: every successful rule
// match must contain at least one returned literal. No condition means always
// evaluate the regex. Alternative branches are only filtered when all of them
// supply a complete condition, so a literal from one branch cannot hide another.
func guaranteedRuleAnchors(r *compiledRule) []string {
	if r == nil {
		return nil
	}
	// Keep the established prefix choice whenever it already filters the rule.
	if prefix := guaranteedRuleAnchor(r); byteSafeAnchor(prefix) {
		return []string{prefix}
	}
	switch r.src.PatternType {
	case PatRegex:
		return requiredRegexAnchors(r.pattern)
	case PatRegexAnd, PatRegexAndNot:
		var best []string
		for _, re := range r.patterns {
			best = preferAnchorCondition(best, requiredRegexAnchors(re))
		}
		return best
	case PatRegexAndOr:
		if first := requiredRegexAnchors(r.first); len(first) > 0 {
			return first
		}
		return alternativeRegexAnchors(r.second)
	case PatRegexOr:
		return alternativeRegexAnchors(r.patterns)
	default:
		return nil
	}
}

func byteSafeAnchor(literal string) bool {
	// RE2 interprets invalid UTF-8 input as RuneError, so a replacement rune
	// in a regex need not be present as its three-byte UTF-8 representation.
	return len(literal) >= 3 && !strings.ContainsRune(literal, utf8.RuneError)
}

func requiredRegexAnchors(re *regexp.Regexp) []string {
	if re == nil {
		return nil
	}
	if prefix, _ := re.LiteralPrefix(); byteSafeAnchor(prefix) {
		return []string{prefix}
	}
	parsed, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return nil
	}
	return requiredSyntaxAnchors(parsed)
}

func alternativeRegexAnchors(res []*regexp.Regexp) []string {
	var branches [][]string
	for _, re := range res {
		condition := requiredRegexAnchors(re)
		if len(condition) == 0 {
			return nil
		}
		branches = append(branches, condition)
	}
	return unionAnchorConditions(branches)
}

func requiredSyntaxAnchors(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase != 0 {
			return nil
		}
		literal := string(re.Rune)
		if byteSafeAnchor(literal) {
			return []string{literal}
		}
	case syntax.OpCapture:
		return requiredSyntaxAnchors(re.Sub[0])
	case syntax.OpPlus:
		return requiredSyntaxAnchors(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return requiredSyntaxAnchors(re.Sub[0])
		}
	case syntax.OpConcat:
		// Each child is necessary, so any complete child condition is enough.
		var best []string
		for _, sub := range re.Sub {
			best = preferAnchorCondition(best, requiredSyntaxAnchors(sub))
		}
		return best
	case syntax.OpAlternate:
		branches := make([][]string, 0, len(re.Sub))
		for _, sub := range re.Sub {
			condition := requiredSyntaxAnchors(sub)
			if len(condition) == 0 {
				return nil
			}
			branches = append(branches, condition)
		}
		return unionAnchorConditions(branches)
	}
	// Optional expressions, character classes, assertions and unknown forms
	// cannot alone prove a required literal. A concatenation may use a sibling.
	return nil
}

func unionAnchorConditions(branches [][]string) []string {
	var anchors []string
	seen := make(map[string]bool)
	for _, branch := range branches {
		if len(branch) == 0 {
			return nil
		}
		for _, literal := range branch {
			if seen[literal] {
				continue
			}
			if len(anchors) == maxRuleAnchors {
				return nil
			}
			seen[literal] = true
			anchors = append(anchors, literal)
		}
	}
	return anchors
}

func preferAnchorCondition(best, candidate []string) []string {
	if len(candidate) == 0 {
		return best
	}
	if len(best) == 0 || len(candidate) < len(best) {
		return candidate
	}
	if len(candidate) > len(best) {
		return best
	}
	shortest := func(condition []string) int {
		length := len(condition[0])
		for _, literal := range condition[1:] {
			if len(literal) < length {
				length = len(literal)
			}
		}
		return length
	}
	if shortest(candidate) > shortest(best) {
		return candidate
	}
	return best
}
