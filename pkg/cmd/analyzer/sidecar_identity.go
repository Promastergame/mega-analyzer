package main

import (
	"path"
	"strings"
	"unicode"
)

// sidecarTarget identifies the analyzed artifact without persisting the local
// filesystem layout. Normalize both separators so cached Windows paths are safe
// when reports are regenerated on another platform.
func sidecarTarget(target, originalAPKPath, packageName string) string {
	if originalAPKPath != "" {
		return sidecarBaseName(originalAPKPath)
	}
	if packageName = strings.TrimSpace(packageName); packageName != "" {
		return sidecarBaseName(packageName)
	}
	label := sidecarBaseName(target)
	if strings.HasPrefix(strings.ToLower(label), "apk_extract_") {
		return "APK"
	}
	return label
}

func sidecarBaseName(value string) string {
	value = strings.TrimSpace(strings.ReplaceAll(value, `\`, "/"))
	value = path.Base(path.Clean(value))
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
	if value == "" || value == "." || value == "/" {
		return "Target"
	}
	return value
}
