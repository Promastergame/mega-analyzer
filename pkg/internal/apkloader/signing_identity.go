package apkloader

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// SigningIdentity is an encrypted, reusable user identity. It is deliberately
// not written to disk: callers decide when to download or use the PKCS#12 file.
type SigningIdentity struct {
	PKCS12 []byte
	SHA256 string
}

// GenerateSigningIdentity creates a new RSA key and self-signed Android signing
// certificate, then exports them as a password-encrypted modern PKCS#12 file.
// It does not log the subject, password, private key, or archive contents.
func GenerateSigningIdentity(name, password string, bits int) (SigningIdentity, error) {
	name = strings.TrimSpace(name)
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) < 1 || utf8.RuneCountInString(name) > 80 || strings.ContainsFunc(name, unicode.IsControl) {
		return SigningIdentity{}, fmt.Errorf("key name must contain 1 to 80 characters without control characters")
	}
	if !utf8.ValidString(password) || len(password) < 8 || len(password) > 1024 {
		return SigningIdentity{}, fmt.Errorf("key password must contain 8 to 1024 UTF-8 bytes")
	}
	if bits != 2048 && bits != 3072 {
		return SigningIdentity{}, fmt.Errorf("RSA key size must be 2048 or 3072 bits")
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return SigningIdentity{}, fmt.Errorf("could not generate the RSA signing key")
	}
	// Random positive 159-bit serial, independent of both the password and name.
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return SigningIdentity{}, fmt.Errorf("could not generate the signing certificate serial")
	}
	serial.SetBit(serial, 0, 1)
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(25, 0, 0),
		SignatureAlgorithm:    x509.SHA256WithRSA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return SigningIdentity{}, fmt.Errorf("could not create the signing certificate")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return SigningIdentity{}, fmt.Errorf("could not read the generated signing certificate")
	}
	archive, err := pkcs12.Modern.Encode(key, cert, nil, password)
	if err != nil {
		return SigningIdentity{}, fmt.Errorf("could not encrypt the signing identity; check the password characters")
	}
	fingerprint := sha256.Sum256(cert.Raw)
	return SigningIdentity{PKCS12: archive, SHA256: hex.EncodeToString(fingerprint[:])}, nil
}
