package pipeline

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"

	"mega-analyzer/pkg/internal/finding"
)

const (
	nativePublicKeyRule   = "native.rodata.embedded_public_key"
	nativeCertificateRule = "native.rodata.embedded_x509"
)

func (i *elfStringInventory) inspectPublicDER(encoded []byte, section string, offset uint64, location finding.Location) {
	if len(i.publicDER) >= 16 || len(encoded) < 40 || len(encoded) > 8192 || encoded[0] != 'M' {
		return
	}
	der := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	n, err := base64.StdEncoding.Strict().Decode(der, encoded)
	if err != nil || n == 0 || der[0] != 0x30 {
		return
	}
	der = der[:n]
	digest := fmt.Sprintf("%x", sha256.Sum256(der))
	if i.publicDER[digest] {
		return
	}
	rule, title, limitation, snippet := describePublicDER(der)
	if rule == "" {
		return
	}
	i.publicDER[digest] = true
	evidence := finding.NewEvidence("parsed_public_der", elfStringOffset(section, offset),
		snippet+" · DER SHA-256 "+digest, location)
	i.addObservation(rule, title, digest, limitation, []finding.Evidence{evidence})
}

func describePublicDER(der []byte) (rule, title, limitation, snippet string) {
	if cert, err := x509.ParseCertificate(der); err == nil {
		return nativeCertificateRule, "Embedded X.509 certificate",
			"The certificate is present in the binary. Its trust role and use by any TLS connection remain unverified.",
			fmt.Sprintf("X.509 %s · Subject %s · Issuer %s", cert.PublicKeyAlgorithm, cert.Subject, cert.Issuer)
	}
	const keyLimitation = "The object is a public key. The data verified with it and the use of any signature check remain unverified."
	const keyTitle = "Embedded public key"
	if key, err := x509.ParsePKIXPublicKey(der); err == nil {
		switch key.(type) {
		case *dsa.PublicKey:
			return nativePublicKeyRule, keyTitle, keyLimitation, "DSA public key (SubjectPublicKeyInfo)"
		case *rsa.PublicKey:
			return nativePublicKeyRule, keyTitle, keyLimitation, "RSA public key (SubjectPublicKeyInfo)"
		case *ecdsa.PublicKey:
			return nativePublicKeyRule, keyTitle, keyLimitation, "EC public key (SubjectPublicKeyInfo)"
		case ed25519.PublicKey:
			return nativePublicKeyRule, keyTitle, keyLimitation, "Ed25519 public key (SubjectPublicKeyInfo)"
		}
	}
	if _, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return nativePublicKeyRule, keyTitle, keyLimitation, "RSA public key (PKCS #1)"
	}
	return "", "", "", ""
}
