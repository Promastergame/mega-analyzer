package web

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Transform jobs have narrower options than analysis jobs. Keep the input and
// output managed by the server, and never let browser flags enable host tools.
func validateWebModeFlags(mode string, args []string) ([]string, error) {
	if mode != "build" && mode != "decode" {
		return validateWorkspaceScanFlags(args)
	}
	allowed := map[string]bool{"-standalone": true}
	if mode == "decode" {
		for _, key := range []string{"-java-view", "-no-resources", "-no-smali", "-copy-original"} {
			allowed[key] = true
		}
	} else {
		allowed["-no-sign"] = true
		allowed["-no-align"] = true
		allowed["-allow-signer-change"] = true
	}
	if len(args) > 16 {
		return nil, fmt.Errorf("too many %s options", mode)
	}
	out := make([]string, 0, len(args))
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		key := args[i]
		if seen[key] {
			return nil, fmt.Errorf("duplicate %s option %s", mode, key)
		}
		seen[key] = true
		if allowed[key] {
			out = append(out, key)
			continue
		}
		if key == "-timeout" && i+1 < len(args) {
			i++
			value := args[i]
			if n, err := strconv.Atoi(value); err == nil && n >= 0 && n <= 86400 {
				out = append(out, key, value)
				continue
			}
			return nil, fmt.Errorf("invalid timeout value for %s", mode)
		}
		if mode == "build" && key == "-compression-mode" && i+1 < len(args) {
			i++
			value := args[i]
			if value == "fast" || value == "balanced" || value == "best" {
				out = append(out, key, value)
				continue
			}
		}
		if mode == "build" && key == "-compression-level" && i+1 < len(args) {
			i++
			value := args[i]
			if n, err := strconv.Atoi(value); err == nil && n >= 0 && n <= 9 {
				out = append(out, key, value)
				continue
			}
			return nil, fmt.Errorf("invalid compression level for %s", mode)
		}
		if mode == "build" && key == "-sign-pkcs12" && i+1 < len(args) {
			i++
			// The browser adapter stages its credential at this fixed path.
			// Never accept a caller-controlled host file path here.
			if args[i] == "/credentials/signing.p12" {
				out = append(out, key, args[i])
				continue
			}
			return nil, fmt.Errorf("invalid signing identity path for %s", mode)
		}
		if mode == "build" && key == "-apk-name" && i+1 < len(args) {
			i++
			value := args[i]
			if validAPKResultName(value) {
				out = append(out, key, value)
				continue
			}
			return nil, fmt.Errorf("invalid apk name for %s", mode)
		}
		return nil, fmt.Errorf("unsupported web %s option %s", mode, key)
	}
	return out, nil
}

func validAPKResultName(name string) bool {
	lower := strings.ToLower(name)
	ext := ".apk"
	if strings.HasSuffix(lower, ".xapk") {
		ext = ".xapk"
	} else if !strings.HasSuffix(lower, ext) {
		return false
	}
	base := name[:len(name)-len(ext)]
	if base == "" || !utf8.ValidString(name) || len(name) > 180 || strings.TrimSpace(base) != base || strings.HasSuffix(base, ".") || base == "." || base == ".." {
		return false
	}
	for _, c := range base {
		if unicode.IsControl(c) || strings.ContainsRune(`<>:"/\|?*`, c) {
			return false
		}
	}
	stem, _, _ := strings.Cut(strings.ToLower(base), ".")
	switch stem {
	case "con", "prn", "aux", "nul", "com0", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "lpt0", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9":
		return false
	}
	return true
}

// Web inputs are not arbitrary CLI arguments. In particular -output/-o,
// -clean-output, -t and mode-switching flags must not override managed paths.
func validateWorkspaceScanFlags(args []string) ([]string, error) {
	switches := map[string]bool{
		"-apkid": true, "-artifacts": true, "-callgraph": true, "-correlations": true, "-deep-scan": true,
		"-fp-strict": true, "-gamemode": true, "-graph-explorer": true, "-jni-bridge": true, "-manifest-audit": true,
		"-medium-all": true, "-ml-patch": true, "-mobsf-all": true, "-no-image-blur": true, "-nsc-audit": true,
		"-sbom": true, "-cert-audit": true, "-permmap": true,
		"-privacy": true, "-sarif": true, "-sast-rules": true, "-top5": true, "-trackers": true,
		"-i-own-this-target": true, "-lab-mode": true,
		"-online-firebase": true, "-online": true,
		"-bundle-export": true, "-bundle-patches": true, "-save-decoded": true,
		"-java-view": true, "-no-resources": true, "-no-smali": true,
		"-copy-original": true, "-standalone": true,
		"-no-html": true, "-no-json": true, "-no-md": true,
	}
	values := map[string]bool{"-profile": true, "-report": true, "-workers": true, "-timeout": true, "-fp-min-score": true, "-bundle-budget": true, "-mem-limit-mb": true, "-online-proxy": true}
	if len(args) > 100 {
		return nil, fmt.Errorf("too many scan options")
	}
	out := make([]string, 0, len(args))
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		key := args[i]
		// The UI sends "-flag=false" for default-on switches it wants disabled;
		// an unchecked checkbox sends nothing, and the analyzer CLI enables
		// those modules by default.
		inlineValue := ""
		if idx := strings.IndexByte(key, '='); idx >= 0 {
			inlineValue = key[idx+1:]
			key = key[:idx]
		}
		if seen[key] {
			return nil, fmt.Errorf("duplicate scan option %s", key)
		}
		seen[key] = true
		if switches[key] {
			if inlineValue != "" && inlineValue != "true" && inlineValue != "false" {
				return nil, fmt.Errorf("invalid value for %s", key)
			}
			if inlineValue != "" {
				out = append(out, key+"="+inlineValue)
			} else {
				out = append(out, key)
			}
			continue
		}
		if !values[key] {
			return nil, fmt.Errorf("unsupported web scan option %s", key)
		}
		var value string
		if inlineValue != "" {
			// "-profile=balanced" inline form: the value came with the flag.
			value = inlineValue
		} else {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("unsupported web scan option %s", key)
			}
			i++
			value = args[i]
		}
		if key == "-online-proxy" {
			// Proxy URLs contain ':' and '@', which the generic safe-arg
			// charset rejects; validate scheme/host instead.
			u, err := url.Parse(value)
			if err != nil || len(value) > 128 || u.Host == "" ||
				(u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h") {
				return nil, fmt.Errorf("invalid proxy URL for %s", key)
			}
		} else if len(value) > 64 || !isSafeArg(value) {
			return nil, fmt.Errorf("invalid value for %s", key)
		}
		if key == "-mem-limit-mb" {
			limit, err := strconv.Atoi(value)
			if err != nil || limit < 0 || limit > 1048576 {
				return nil, fmt.Errorf("invalid memory limit in MiB")
			}
		} else if key == "-bundle-budget" {
			if value != "compact" && value != "large" {
				return nil, fmt.Errorf("invalid bundle budget")
			}
		} else if key == "-online-proxy" {
			// Scheme/host validated above; nothing numeric to check.
		} else if key == "-profile" || key == "-report" {
			// Built-in preset names only: profiles cannot read a host path.
			if strings.ContainsAny(value, "/.") || strings.HasPrefix(value, "-") {
				return nil, fmt.Errorf("invalid preset")
			}
		} else {
			n, err := strconv.ParseFloat(value, 64)
			if err != nil || n != n || n < -1 || n > 1000000 {
				return nil, fmt.Errorf("invalid numeric scan option %s", key)
			}
		}
		out = append(out, key, value)
	}
	return out, nil
}
