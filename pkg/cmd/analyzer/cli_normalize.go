package main

import (
	"flag"
	"strings"
)

// ═══════════════════════════════════════════════════════════════════════════════
// ARG NORMALIZATION
// ═══════════════════════════════════════════════════════════════════════════════

// boolFlag mirrors the unexported interface the standard "flag" package uses
// internally (flag.boolFlag) to detect flags that don't take a value on the
// command line. Any flag.Value implementation with an IsBoolFlag() bool method
// (as produced by flag.BoolVar) satisfies this structurally.
type boolFlag interface {
	IsBoolFlag() bool
}

// valueFlagsFromFlagSet derives the set of value-taking flag names (both "-x"
// and "--x" spellings) directly from a FlagSet's registrations, so the set can
// never drift out of sync with the flags actually registered in Parse().
func valueFlagsFromFlagSet(fs *flag.FlagSet) map[string]bool {
	valueFlags := make(map[string]bool)
	if fs == nil {
		return valueFlags
	}
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			return
		}
		valueFlags["-"+f.Name] = true
		valueFlags["--"+f.Name] = true
	})
	return valueFlags
}

// defaultValuelessFlags maps flags registered as value-taking (e.g. IntVar)
// that are also useful bare. When the flag appears without "=N" and the next
// arg is not a number, a sensible default is appended so normalizeArgs does
// not swallow a following positional (e.g. the target path) as the value.
var defaultValuelessFlags = map[string]string{
	"-gc-percent":  "200",
	"--gc-percent": "200",
}

func normalizeArgs(args []string, fs *flag.FlagSet) []string {
	valueFlags := valueFlagsFromFlagSet(fs)

	// Rewrite bare value-flags that have a default so they keep their own
	// value instead of consuming the next argument.
	rewritten := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if def, ok := defaultValuelessFlags[arg]; ok {
			if i+1 >= len(args) || !isPlainNumber(args[i+1]) {
				arg = arg + "=" + def
			}
		}
		rewritten = append(rewritten, arg)
	}
	args = rewritten

	flags := make([]string, 0, len(args))
	positional := make([]string, 0, 2)

	for i := 0; i < len(args); i++ {
		arg := args[i]

		if !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			continue
		}

		flags = append(flags, arg)

		name := arg
		if eq := strings.IndexByte(arg, '='); eq != -1 {
			name = arg[:eq]
		} else if valueFlags[name] && i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}

	return append(flags, positional...)
}

func isPlainNumber(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
