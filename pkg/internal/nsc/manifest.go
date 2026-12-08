package nsc

import (
	"bytes"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"

	"mega-analyzer/pkg/internal/apkloader/axml"
)

// Manifest signals select the network policy and determine whether debug
// overrides are active. On API 24+, a networkSecurityConfig declaration takes
// precedence over usesCleartextTraffic. Binary AXML is decoded before reading
// the same attributes, so obfuscated resource filenames retain their context.

// ManifestSignals carries manifest attributes into the audit. Zero value
// means "manifest unknown" and preserves the old behavior exactly.
type ManifestSignals struct {
	Found                    bool
	Debuggable               bool
	CleartextPermitted       *bool // nil = attribute absent/unknown
	HasNetworkSecurityConfig bool  // On API 24+, NSC supersedes usesCleartextTraffic.
}

// LocateManifest looks for a text AndroidManifest.xml under an extracted
// APK directory (apktool root, jadx resources/, Gradle source tree).
func LocateManifest(root string) string {
	candidates := []string{
		filepath.Join(root, "AndroidManifest.xml"),
		filepath.Join(root, "resources", "AndroidManifest.xml"),
		filepath.Join(root, "app", "src", "main", "AndroidManifest.xml"),
	}
	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

// ReadManifestSignals extracts the NSC-relevant attributes from a manifest.
// Unreadable or malformed text/binary files yield Found=false.
func ReadManifestSignals(path string) ManifestSignals {
	data, err := readFileCappedManifest(path)
	if err != nil || len(data) == 0 {
		return ManifestSignals{}
	}
	if axml.IsBinaryXML(data) {
		text, err := axml.Render(data)
		if err != nil {
			return ManifestSignals{}
		}
		data = []byte(text)
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = false
	for {
		tok, err := d.Token()
		if err != nil {
			return ManifestSignals{}
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "application" {
			continue
		}
		var ms ManifestSignals
		ms.Found = true
		for _, a := range start.Attr {
			if a.Name.Space != "http://schemas.android.com/apk/res/android" {
				continue
			}
			switch a.Name.Local {
			case "networkSecurityConfig":
				ms.HasNetworkSecurityConfig = a.Value != ""
			case "debuggable":
				ms.Debuggable = a.Value == "true"
			case "usesCleartextTraffic":
				v := a.Value == "true"
				ms.CleartextPermitted = &v
			}
		}
		return ms
	}
}

func readFileCappedManifest(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 8<<20))
}
