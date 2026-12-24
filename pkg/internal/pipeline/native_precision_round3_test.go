package pipeline

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestNativeTLSCheckSignatureDoesNotEstablishAPKIntegrityGate(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		keep       bool
	}{
		{"Go certificate methods", "\x00crypto/x509.(*Certificate).CheckSignatureFrom\x00crypto/x509.checkSignature\x00", false},
		{"binary offset preservation", "\xff\x80\x00crypto/x509.checkSignature\x00", false},
		{"app gate", "\x00main.checkSignature\x00", true},
		{"mixed line", "\x00crypto/x509.checkSignature\x00main.checkSignature\x00", true},
		{"unqualified reflection name", "\x00CheckSignature\x00", true},
		{"unrelated prose", "this crypto/x509.checkSignature is a log message", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := []byte("\x7fELF\n" + tc.line + "\n")
			analysis := &types.FileAnalysis{Path: "lib/sample.so", Matches: []types.Match{{
				SourceLocation: types.SourceLocation{Line: 2},
				Categorized:    types.Categorized{Category: types.CategorySignatureCheck},
				Pattern:        "Signature check call", Text: "truncated binary prefix",
			}}}
			refineNativeCryptoReferences(content, analysis)
			if (len(analysis.Matches) != 0) != tc.keep {
				t.Fatalf("keep=%t, findings=%+v", tc.keep, analysis.Matches)
			}
		})
	}
}

func TestNativeTLSCheckSignatureLocalAPK(t *testing.T) {
	archive, err := zip.OpenReader("../../../viruses/ecdd92123fbe0f566c88b94965e26203c9fd99ef62c9316beede94f212cd0c25.apk")
	if err != nil {
		t.Skip("local APK fixture unavailable")
	}
	defer archive.Close()
	for _, entry := range archive.File {
		if entry.Name != "lib/arm64-v8a/liblocal-service.so" {
			continue
		}
		reader, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		lower := nativeSignatureASCIIFold(data)
		index := bytes.Index(lower, []byte("checksignature"))
		if index < 0 {
			t.Fatal("sample signature reference missing")
		}
		line := 1 + bytes.Count(data[:index], []byte{'\n'})
		if !nativeCertificateSignatureReferencesOnly(data, line) {
			t.Fatalf("X.509 reference on line %d retained APK signature gate", line)
		}
		// A separate app symbol on the same binary line must remain detectable.
		mutated := append([]byte(nil), data...)
		index = bytes.Index(mutated, []byte("crypto/x509.checkSignature"))
		if index < 0 {
			t.Fatal("qualified sample signature reference missing")
		}
		copy(mutated[index:index+len("crypto/x509")], strings.Repeat("a", len("crypto/x509")))
		if nativeCertificateSignatureReferencesOnly(mutated, line) {
			t.Fatal("app-defined signature symbol was hidden by TLS co-presence")
		}
		return
	}
	t.Fatal("local-service fixture missing")
}
