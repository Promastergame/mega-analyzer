// Package pkcs12 reads and writes single-identity PKCS#12 keystores (RFC 7292).
package pkcs12

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	oidData            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidLocalKeyID      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}
	oidX509Certificate = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidKeyBag          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 1}
	oidShroudedKeyBag  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidCertBag         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	errInvalid         = errors.New("pkcs12: invalid keystore")
	errUnsupported     = errors.New("pkcs12: unsupported keystore algorithm or structure")
	errAuthentication  = errors.New("pkcs12: keystore authentication failed")
)

type pfx struct {
	Version  int
	AuthSafe contentInfo
	MAC      macData `asn1:"optional"`
}

type contentInfo struct {
	Type    asn1.ObjectIdentifier
	Content asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type encryptedData struct {
	Version int
	Content encryptedContentInfo
}

type encryptedContentInfo struct {
	Type      asn1.ObjectIdentifier
	Algorithm pkix.AlgorithmIdentifier
	Data      []byte `asn1:"tag:0,optional"`
}

type encryptedPrivateKey struct {
	Algorithm pkix.AlgorithmIdentifier
	Data      []byte
}

type safeBag struct {
	Type       asn1.ObjectIdentifier
	Value      asn1.RawValue `asn1:"explicit,tag:0"`
	Attributes asn1.RawValue `asn1:"optional,set"`
}

type bagAttribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

type certificateBag struct {
	Type  asn1.ObjectIdentifier
	Value []byte `asn1:"explicit,tag:0"`
}

type macData struct {
	MAC        digestInfo
	Salt       []byte
	Iterations int `asn1:"optional,default:1"`
}

type digestInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Digest    []byte
}

const (
	maxStoreSize     = 8 << 20
	maxPasswordSize  = 16 << 10
	exportIterations = 2048
)

// Encode creates an AES-256 encrypted keystore with a SHA-256 MAC.
func Encode(key crypto.Signer, cert *x509.Certificate, password string) ([]byte, error) {
	if key == nil || cert == nil || len(cert.Raw) == 0 || !validPassword(password) || !matchesKey(key, cert) {
		return nil, errInvalid
	}
	plainKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, errUnsupported
	}
	defer clear(plainKey)
	keyAlgorithm, keyCiphertext, err := encrypt(plainKey, password)
	if err != nil {
		return nil, err
	}
	keyValue, err := asn1.Marshal(encryptedPrivateKey{Algorithm: keyAlgorithm, Data: keyCiphertext})
	if err != nil {
		return nil, err
	}
	certValue, err := asn1.Marshal(certificateBag{Type: oidX509Certificate, Value: cert.Raw})
	if err != nil {
		return nil, err
	}
	// localKeyId associates the two bags for readers that select identities
	// by bag attributes. SHA-1 here is an identifier, separate from the MAC.
	keyID := sha1.Sum(cert.Raw)
	der, err := asn1.MarshalWithParams([]bagAttribute{{Type: oidLocalKeyID,
		Values: []asn1.RawValue{{Tag: asn1.TagOctetString, Bytes: keyID[:]}}}}, "set")
	if err != nil {
		return nil, err
	}
	attrs := asn1.RawValue{FullBytes: der}
	keySafe, err := asn1.Marshal([]safeBag{{Type: oidShroudedKeyBag, Value: explicit(keyValue), Attributes: attrs}})
	if err != nil {
		return nil, err
	}
	certSafe, err := asn1.Marshal([]safeBag{{Type: oidCertBag, Value: explicit(certValue), Attributes: attrs}})
	if err != nil {
		return nil, err
	}
	certAlgorithm, certCiphertext, err := encrypt(certSafe, password)
	if err != nil {
		return nil, err
	}
	certContent, err := asn1.Marshal(encryptedData{Content: encryptedContentInfo{
		Type: oidData, Algorithm: certAlgorithm, Data: certCiphertext,
	}})
	if err != nil {
		return nil, err
	}
	keyContent, err := dataContent(keySafe)
	if err != nil {
		return nil, err
	}
	authSafe, err := asn1.Marshal([]contentInfo{{Type: oidEncryptedData, Content: explicit(certContent)}, keyContent})
	if err != nil {
		return nil, err
	}
	authContent, err := dataContent(authSafe)
	if err != nil {
		return nil, err
	}
	mac := macData{MAC: digestInfo{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}},
		Salt: make([]byte, 16), Iterations: exportIterations}
	if _, err := rand.Read(mac.Salt); err != nil {
		return nil, err
	}
	bmp := passwordBMP(password)
	defer clear(bmp)
	budget := newKDFBudget()
	mac.MAC.Digest, err = mac.digest(authSafe, password, bmp, &budget)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(pfx{Version: 3, AuthSafe: authContent, MAC: mac})
}

// DecodeChain reads one private key and returns its matching certificate and
// the remaining certificates in archive order.
func DecodeChain(data []byte, password string) (crypto.Signer, *x509.Certificate, []*x509.Certificate, error) {
	if len(data) == 0 || len(data) > maxStoreSize || !validPassword(password) {
		return nil, nil, nil, errInvalid
	}
	var store pfx
	if unmarshal(data, &store) != nil || store.Version != 3 || !store.AuthSafe.Type.Equal(oidData) {
		return nil, nil, nil, errInvalid
	}
	var authSafe []byte
	if unmarshal(store.AuthSafe.Content.Bytes, &authSafe) != nil {
		return nil, nil, nil, errInvalid
	}
	bmp := passwordBMP(password)
	defer clear(bmp)
	budget := newKDFBudget()
	if len(store.MAC.MAC.Algorithm.Algorithm) == 0 {
		if password != "" {
			return nil, nil, nil, errAuthentication
		}
	} else if err := store.MAC.verify(authSafe, password, bmp, &budget); err != nil {
		// Some producers distinguish an empty password from a null password.
		if password != "" || !errors.Is(err, errAuthentication) {
			return nil, nil, nil, err
		}
		bmp = nil
		if err := store.MAC.verify(authSafe, password, bmp, &budget); err != nil {
			return nil, nil, nil, err
		}
	}
	key, certs, err := readIdentity(authSafe, password, bmp, &budget)
	if err != nil {
		return nil, nil, nil, err
	}
	for i, cert := range certs {
		if matchesKey(key, cert) {
			chain := append(certs[:i:i], certs[i+1:]...)
			return key, cert, chain, nil
		}
	}
	return nil, nil, nil, errInvalid
}

func readIdentity(authSafe []byte, password string, bmp []byte, budget *kdfBudget) (crypto.Signer, []*x509.Certificate, error) {
	contents, err := unmarshalSequence[contentInfo](authSafe, 16)
	if err != nil || len(contents) == 0 {
		return nil, nil, errInvalid
	}
	var key crypto.Signer
	var certs []*x509.Certificate
	count := 0
	for _, content := range contents {
		bags, err := content.bags(password, bmp, budget, 128-count)
		if err != nil {
			return nil, nil, err
		}
		count += len(bags)
		for _, bag := range bags {
			switch {
			case bag.Type.Equal(oidKeyBag), bag.Type.Equal(oidShroudedKeyBag):
				if key != nil {
					return nil, nil, errInvalid
				}
				key, err = bag.readKey(password, bmp, budget)
				if err != nil {
					return nil, nil, err
				}
			case bag.Type.Equal(oidCertBag):
				var wire certificateBag
				if unmarshal(bag.Value.Bytes, &wire) != nil || !wire.Type.Equal(oidX509Certificate) {
					return nil, nil, errUnsupported
				}
				cert, err := x509.ParseCertificate(wire.Value)
				if err != nil {
					return nil, nil, errInvalid
				}
				certs = append(certs, cert)
			}
		}
	}
	if key == nil || len(certs) == 0 {
		return nil, nil, errInvalid
	}
	return key, certs, nil
}

func (content contentInfo) bags(password string, bmp []byte, budget *kdfBudget, limit int) ([]safeBag, error) {
	var der []byte
	switch {
	case content.Type.Equal(oidData):
		if unmarshal(content.Content.Bytes, &der) != nil {
			return nil, errInvalid
		}
	case content.Type.Equal(oidEncryptedData):
		var encrypted encryptedData
		if unmarshal(content.Content.Bytes, &encrypted) != nil || encrypted.Version != 0 || !encrypted.Content.Type.Equal(oidData) {
			return nil, errInvalid
		}
		var err error
		der, err = decrypt(encrypted.Content.Algorithm, encrypted.Content.Data, password, bmp, budget)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errUnsupported
	}
	return unmarshalSequence[safeBag](der, limit)
}

func (bag safeBag) readKey(password string, bmp []byte, budget *kdfBudget) (crypto.Signer, error) {
	der := bag.Value.Bytes
	if bag.Type.Equal(oidShroudedKeyBag) {
		var envelope encryptedPrivateKey
		if unmarshal(der, &envelope) != nil {
			return nil, errInvalid
		}
		var err error
		der, err = decrypt(envelope.Algorithm, envelope.Data, password, bmp, budget)
		if err != nil {
			return nil, err
		}
		defer clear(der)
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errInvalid
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errUnsupported
	}
	return signer, nil
}

func matchesKey(key crypto.Signer, cert *x509.Certificate) bool {
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return false
	}
	certPublic, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	return err == nil && bytes.Equal(public, certPublic)
}

func validPassword(password string) bool {
	return len(password) <= maxPasswordSize && utf8.ValidString(password)
}

func passwordBMP(password string) []byte {
	codeUnits := utf16.Encode([]rune(password))
	data := make([]byte, 2*(len(codeUnits)+1))
	for i, unit := range codeUnits {
		binary.BigEndian.PutUint16(data[2*i:], unit)
	}
	clear(codeUnits)
	return data
}

func explicit(der []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: der}
}

func dataContent(der []byte) (contentInfo, error) {
	octets, err := asn1.Marshal(der)
	return contentInfo{Type: oidData, Content: explicit(octets)}, err
}

func unmarshal(der []byte, dst any) error {
	rest, err := asn1.Unmarshal(der, dst)
	if err != nil || len(rest) != 0 {
		return errInvalid
	}
	return nil
}

// Parse one element at a time so the declared input size cannot cause
// encoding/asn1 to allocate a slice for an unbounded number of bags.
func unmarshalSequence[T any](der []byte, limit int) ([]T, error) {
	var sequence asn1.RawValue
	if unmarshal(der, &sequence) != nil || sequence.Class != asn1.ClassUniversal ||
		sequence.Tag != asn1.TagSequence || !sequence.IsCompound {
		return nil, errInvalid
	}
	var values []T
	for rest := sequence.Bytes; len(rest) > 0; {
		if len(values) == limit {
			return nil, errInvalid
		}
		var value T
		var err error
		rest, err = asn1.Unmarshal(rest, &value)
		if err != nil {
			return nil, errInvalid
		}
		values = append(values, value)
	}
	return values, nil
}
