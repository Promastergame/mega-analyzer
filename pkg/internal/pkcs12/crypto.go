package pkcs12

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"hash"
)

var (
	oidSHA256     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidPBKDF2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidPBES2      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBMAC1     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 14}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

type kdfBudget int

func newKDFBudget() kdfBudget { return 4_000_000 }

func (b *kdfBudget) consume(salt []byte, iterations, blocks int) bool {
	if len(salt) > 1024 || iterations < 1 || iterations > 2_000_000 || iterations*blocks > int(*b) {
		return false
	}
	*b -= kdfBudget(iterations * blocks)
	return true
}

type algorithmPair struct {
	KDF    pkix.AlgorithmIdentifier
	Scheme pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

type legacyPBEParams struct {
	Salt       []byte
	Iterations int
}

func hmacHash(oid asn1.ObjectIdentifier) func() hash.Hash {
	switch oid.String() {
	case "1.2.840.113549.2.7":
		return sha1.New
	case "1.2.840.113549.2.8":
		return sha256.New224
	case "1.2.840.113549.2.9":
		return sha256.New
	case "1.2.840.113549.2.10":
		return sha512.New384
	case "1.2.840.113549.2.11":
		return sha512.New
	}
	return nil
}

func digestHash(oid asn1.ObjectIdentifier) func() hash.Hash {
	switch oid.String() {
	case "1.3.14.3.2.26":
		return sha1.New
	case "2.16.840.1.101.3.4.2.4":
		return sha256.New224
	case "2.16.840.1.101.3.4.2.1":
		return sha256.New
	case "2.16.840.1.101.3.4.2.2":
		return sha512.New384
	case "2.16.840.1.101.3.4.2.3":
		return sha512.New
	}
	return nil
}

func decodePBKDF2(algorithm pkix.AlgorithmIdentifier) (pbkdf2Params, error) {
	var params pbkdf2Params
	if !algorithm.Algorithm.Equal(oidPBKDF2) {
		return params, errUnsupported
	}
	if err := unmarshal(algorithm.Parameters.FullBytes, &params); err != nil {
		return params, err
	}
	return params, nil
}

func (p pbkdf2Params) key(password string, length int, budget *kdfBudget) ([]byte, error) {
	prf := sha1.New // RFC 8018 default
	if len(p.PRF.Algorithm) != 0 {
		prf = hmacHash(p.PRF.Algorithm)
		if prf == nil {
			return nil, errUnsupported
		}
	}
	size := prf().Size()
	if !budget.consume(p.Salt, p.Iterations, (length+size-1)/size) {
		return nil, errInvalid
	}
	return pbkdf2.Key(prf, password, p.Salt, p.Iterations, length)
}

func (m macData) verify(message []byte, password string, bmp []byte, budget *kdfBudget) error {
	digest, err := m.digest(message, password, bmp, budget)
	if err != nil {
		return err
	}
	if !hmac.Equal(digest, m.MAC.Digest) {
		return errAuthentication
	}
	return nil
}

func (m macData) digest(message []byte, password string, bmp []byte, budget *kdfBudget) ([]byte, error) {
	var newHash func() hash.Hash
	var key []byte
	var err error
	if m.MAC.Algorithm.Algorithm.Equal(oidPBMAC1) {
		var pair algorithmPair
		if unmarshal(m.MAC.Algorithm.Parameters.FullBytes, &pair) != nil {
			return nil, errInvalid
		}
		params, err := decodePBKDF2(pair.KDF)
		if err != nil {
			return nil, err
		}
		newHash = hmacHash(pair.Scheme.Algorithm)
		if newHash == nil || params.KeyLength < 20 || params.KeyLength > 64 {
			return nil, errUnsupported
		}
		key, err = params.key(password, params.KeyLength, budget)
		if err != nil {
			return nil, err
		}
	} else {
		newHash = digestHash(m.MAC.Algorithm.Algorithm)
		if newHash == nil {
			return nil, errUnsupported
		}
		key, err = pkcs12KDF(newHash, m.Salt, bmp, m.Iterations, 3, newHash().Size(), budget)
		if err != nil {
			return nil, err
		}
	}
	defer clear(key)
	mac := hmac.New(newHash, key)
	mac.Write(message)
	return mac.Sum(nil), nil
}

func encrypt(plain []byte, password string) (pkix.AlgorithmIdentifier, []byte, error) {
	var algorithm pkix.AlgorithmIdentifier
	salt := make([]byte, 16)
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(salt); err != nil {
		return algorithm, nil, err
	}
	if _, err := rand.Read(iv); err != nil {
		return algorithm, nil, err
	}
	params := pbkdf2Params{Salt: salt, Iterations: exportIterations,
		PRF: pkix.AlgorithmIdentifier{Algorithm: oidHMACSHA256, Parameters: asn1.NullRawValue}}
	kdf, err := asn1.Marshal(params)
	if err != nil {
		return algorithm, nil, err
	}
	encodedIV, err := asn1.Marshal(iv)
	if err != nil {
		return algorithm, nil, err
	}
	pbes2, err := asn1.Marshal(algorithmPair{
		KDF:    pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: kdf}},
		Scheme: pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: encodedIV}},
	})
	if err != nil {
		return algorithm, nil, err
	}
	budget := newKDFBudget()
	key, err := params.key(password, 32, &budget)
	if err != nil {
		return algorithm, nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return algorithm, nil, err
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	ciphertext := make([]byte, len(plain)+pad)
	copy(ciphertext, plain)
	for i := len(plain); i < len(ciphertext); i++ {
		ciphertext[i] = byte(pad)
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, ciphertext)
	return pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: pbes2}}, ciphertext, nil
}

func decrypt(algorithm pkix.AlgorithmIdentifier, ciphertext []byte, password string, bmp []byte, budget *kdfBudget) ([]byte, error) {
	var size int
	var decryptBlocks func(dst, src []byte)
	if algorithm.Algorithm.Equal(oidPBES2) {
		block, iv, err := pbes2Block(algorithm, password, budget)
		if err != nil {
			return nil, err
		}
		size = block.BlockSize()
		decryptBlocks = cipher.NewCBCDecrypter(block, iv).CryptBlocks
	} else {
		var err error
		size, decryptBlocks, err = legacyDecryptor(algorithm, bmp, budget)
		if err != nil {
			return nil, err
		}
	}
	if len(ciphertext) == 0 || len(ciphertext)%size != 0 {
		return nil, errInvalid
	}
	plain := make([]byte, len(ciphertext))
	decryptBlocks(plain, ciphertext)
	pad := int(plain[len(plain)-1])
	valid := subtle.ConstantTimeLessOrEq(1, pad) & subtle.ConstantTimeLessOrEq(pad, size)
	for i := 1; i <= size; i++ {
		valid &= 1 ^ (subtle.ConstantTimeLessOrEq(i, pad) & (1 ^ subtle.ConstantTimeByteEq(byte(pad), plain[len(plain)-i])))
	}
	if valid != 1 {
		clear(plain)
		return nil, errAuthentication
	}
	return plain[:len(plain)-pad], nil
}

func pbes2Block(algorithm pkix.AlgorithmIdentifier, password string, budget *kdfBudget) (cipher.Block, []byte, error) {
	var pair algorithmPair
	if unmarshal(algorithm.Parameters.FullBytes, &pair) != nil {
		return nil, nil, errInvalid
	}
	var length int
	switch pair.Scheme.Algorithm.String() {
	case "2.16.840.1.101.3.4.1.2":
		length = 16
	case "2.16.840.1.101.3.4.1.22":
		length = 24
	case "2.16.840.1.101.3.4.1.42":
		length = 32
	default:
		return nil, nil, errUnsupported
	}
	var iv []byte
	if unmarshal(pair.Scheme.Parameters.FullBytes, &iv) != nil || len(iv) != aes.BlockSize {
		return nil, nil, errInvalid
	}
	params, err := decodePBKDF2(pair.KDF)
	if err != nil {
		return nil, nil, err
	}
	if params.KeyLength != 0 && params.KeyLength != length {
		return nil, nil, errInvalid
	}
	key, err := params.key(password, length, budget)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	return block, iv, err
}

func legacyDecryptor(algorithm pkix.AlgorithmIdentifier, bmp []byte, budget *kdfBudget) (int, func(dst, src []byte), error) {
	var keySize int
	switch algorithm.Algorithm.String() {
	case "1.2.840.113549.1.12.1.3":
		keySize = 24
	case "1.2.840.113549.1.12.1.5":
		keySize = 16
	case "1.2.840.113549.1.12.1.6":
		keySize = 5
	default:
		return 0, nil, errUnsupported
	}
	var params legacyPBEParams
	if unmarshal(algorithm.Parameters.FullBytes, &params) != nil {
		return 0, nil, errInvalid
	}
	key, err := pkcs12KDF(sha1.New, params.Salt, bmp, params.Iterations, 1, keySize, budget)
	if err != nil {
		return 0, nil, err
	}
	defer clear(key)
	const size = des.BlockSize
	iv, err := pkcs12KDF(sha1.New, params.Salt, bmp, params.Iterations, 2, size, budget)
	if err != nil {
		return 0, nil, err
	}
	if keySize == 24 {
		block, err := des.NewTripleDESCipher(key)
		if err != nil {
			return 0, nil, err
		}
		return size, cipher.NewCBCDecrypter(block, iv).CryptBlocks, nil
	}
	words := expandRC2Key(key)
	return size, func(dst, src []byte) {
		defer clear(words[:])
		previous := iv
		for start := 0; start < len(src); start += size {
			block := src[start : start+size]
			plain := dst[start : start+size]
			decryptRC2Block(plain, block, &words)
			subtle.XORBytes(plain, plain, previous)
			previous = block
		}
	}, nil
}

// pkcs12KDF implements RFC 7292 appendix B.2. The diversifier identifies
// encryption keys (1), initialization vectors (2) or MAC keys (3).
func pkcs12KDF(newHash func() hash.Hash, salt, bmp []byte, iterations int, diversifier byte, length int, budget *kdfBudget) ([]byte, error) {
	h := newHash()
	u, v := h.Size(), h.BlockSize()
	if !budget.consume(salt, iterations, (length+u-1)/u) {
		return nil, errInvalid
	}
	d := bytes.Repeat([]byte{diversifier}, v)
	stretchSize := func(n int) int { return (n + v - 1) / v * v }
	saltSize := stretchSize(len(salt))
	input := make([]byte, saltSize+stretchSize(len(bmp)))
	defer clear(input)
	for i := range saltSize {
		input[i] = salt[i%len(salt)]
	}
	for i := saltSize; i < len(input); i++ {
		input[i] = bmp[(i-saltSize)%len(bmp)]
	}
	out := make([]byte, 0, length)
	a := make([]byte, 0, u)
	defer func() { clear(a) }()
	for len(out) < length {
		h.Reset()
		h.Write(d)
		h.Write(input)
		a = h.Sum(a[:0])
		for round := 1; round < iterations; round++ {
			h.Reset()
			h.Write(a)
			a = h.Sum(a[:0])
		}
		out = append(out, a[:min(u, length-len(out))]...)
		if len(out) == length {
			break
		}
		for start := 0; start < len(input); start += v {
			carry := 1
			for k := v - 1; k >= 0; k-- {
				carry += int(input[start+k]) + int(a[k%u])
				input[start+k] = byte(carry)
				carry >>= 8
			}
		}
	}
	return out, nil
}
