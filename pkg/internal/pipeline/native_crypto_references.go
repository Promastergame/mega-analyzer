package pipeline

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

var nativeCryptoReferences = [...]struct {
	marker, rule, title string
	category            types.Category
}{
	{"AES/CBC/", "native.crypto.transformation_reference", "Native cipher transformation reference", types.CategoryEncryptedData},
	{"AES/ECB/", "native.crypto.transformation_reference", "Native cipher transformation reference", types.CategoryEncryptedData},
	{"AES/GCM/", "native.crypto.transformation_reference", "Native cipher transformation reference", types.CategoryEncryptedData},
	{"javax/net/ssl/X509TrustManager", "native.tls.trust_manager_reference", "Native TLS type reference", types.CategoryNetwork},
}

var nativePostQuantumMarkers = [...]struct {
	marker, familyID, family string
}{
	{"OQS_KEM_ml_kem_768", "ml_kem", "ML-KEM"},
	{"OQS_SIG_ml_dsa_65", "ml_dsa", "ML-DSA"},
	{"OQS_SIG_slh_dsa_sha2_128s", "slh_dsa", "SLH-DSA"},
	{"PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair", "ml_kem", "ML-KEM"},
	{"PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair", "ml_dsa", "ML-DSA"},
	{"PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_crypto_sign_keypair", "slh_dsa", "SLH-DSA"},
}

func refineNativeCryptoReferences(content []byte, analysis *types.FileAnalysis) {
	// Text rules capture arbitrary newline-delimited regions in a binary. Use
	// the matched bytes and their file offset as evidence for specific markers.
	analysis.Matches = slices.DeleteFunc(analysis.Matches, func(match types.Match) bool {
		if match.Category == types.CategorySignatureCheck && match.Pattern == "Signature check call" &&
			nativeCertificateSignatureReferencesOnly(content, match.Line) {
			return true
		}
		if match.Category == types.CategoryProFeature {
			// A native symbol named hasFeature/isFeatureEnabled is also used
			// for CPU/protocol capability checks. No paid gate is established
			// by this text-only matcher in a native binary.
			switch match.Pattern {
			case "Has feature check", "Feature unlock check", "Feature access check", "Feature enabled check":
				return true
			}
		}
		switch match.Pattern {
		case "AES encryption", "TLS trust manager reference; pinning not established", "X.509 trust manager reference; pinning not established":
			return true
		}
		return false
	})
	for _, ref := range nativeCryptoReferences {
		offset := bytes.Index(content, []byte(ref.marker))
		if offset < 0 {
			continue
		}
		m := newMatch(ref.category, analysis.Path, 0, ref.title, ref.marker, false)
		m.Severity, m.Score, m.EvidenceType = types.SeverityInfo, 0, "native_string"
		m.Metadata = map[string]string{"rule_id": ref.rule, "title": ref.title, "finding_kind": "inventory"}
		m.Evidence = []finding.Evidence{finding.NewEvidence("native_string",
			fmt.Sprintf("Matched bytes at file offset 0x%x", offset), ref.marker, finding.Location{File: analysis.Path})}
		m.Explanation = &finding.Explanation{Status: "observation", Summary: ref.title,
			NextChecks: []string{"Inspect native references to these bytes to establish their use."}}
		analysis.Matches = append(analysis.Matches, m)
	}
	for _, ref := range nativePostQuantumMarkers {
		offset := bytes.Index(content, []byte(ref.marker))
		if offset < 0 {
			continue
		}
		title := "Native post-quantum cryptography symbol reference: " + ref.family
		m := newMatch(types.CategoryCryptoObservation, analysis.Path, 0, title, ref.marker, false)
		m.Severity, m.Score, m.EvidenceType = types.SeverityInfo, 2, "native_symbol_reference"
		m.Confidence = "high"
		m.Metadata = map[string]string{"rule_id": "native.crypto.post_quantum." + ref.familyID,
			"title": title, "finding_kind": "inventory", "detector": "native_crypto_references"}
		m.ReasonForSeverity = "A recognized post-quantum library symbol is present; its execution and role in a negotiated protocol are not established."
		m.Evidence = []finding.Evidence{finding.NewEvidence("native_symbol_reference",
			fmt.Sprintf("Matched symbol bytes at file offset 0x%x", offset), ref.marker, finding.Location{File: analysis.Path})}
		m.Explanation = &finding.Explanation{Status: "observation", Summary: title,
			Limitations: []string{"A native symbol reference does not establish that the routine executes or that the application uses post-quantum cryptography end to end."},
			NextChecks:  []string{"Inspect references and callers to confirm the symbol is linked into an active key exchange or signature path."}}
		analysis.Matches = append(analysis.Matches, m)
	}
}

// Native matcher locations refer to newline-delimited binary runs, which can
// extend far beyond the truncated Text/Context. Suppress this generic gate only
// when every occurrence on its original line is a qualified X.509 Go symbol.
// Another app-defined checkSignature on the same line keeps the observation.
func nativeCertificateSignatureReferencesOnly(content []byte, lineNumber int) bool {
	if lineNumber <= 0 {
		return false
	}
	line := content
	for current := 1; current < lineNumber; current++ {
		index := bytes.IndexByte(line, '\n')
		if index < 0 {
			return false
		}
		line = line[index+1:]
	}
	if index := bytes.IndexByte(line, '\n'); index >= 0 {
		line = line[:index]
	}
	lower := nativeSignatureASCIIFold(line)
	found := false
	for start := 0; start < len(lower); {
		index := bytes.Index(lower[start:], []byte("checksignature"))
		if index < 0 {
			return found
		}
		index += start
		begin := index
		for begin > 0 && line[begin-1] >= 33 && line[begin-1] <= 126 {
			begin--
		}
		prefix := string(line[begin:index])
		if !strings.HasPrefix(prefix, "crypto/x509.") {
			return false
		}
		end := index + len("checksignature")
		for end < len(line) && line[end] >= 33 && line[end] <= 126 {
			end++
		}
		if begin > 0 && line[begin-1] != 0 || end < len(line) && line[end] != 0 {
			return false
		}
		found = true
		start = index + len("checksignature")
	}
	return found
}

func nativeSignatureASCIIFold(value []byte) []byte {
	// Unicode lowercasing can replace invalid UTF-8 and change binary offsets.
	lower := bytes.Clone(value)
	for i, b := range lower {
		if b >= 'A' && b <= 'Z' {
			lower[i] = b + ('a' - 'A')
		}
	}
	return lower
}
