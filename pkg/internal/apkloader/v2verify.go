package apkloader

// Offline APK Signature Scheme v2/v3 verifier (pure Go).
//
// Recomputes chunked content digests, checks them against the block, and
// verifies the RSA signatures over signed-data. Used fail-closed after
// signing: an APK we cannot prove is never shipped as "signed".

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
)

// sigAlgRSA512 is RSASSA-PKCS1-v1_5 with SHA-512. Real-world APKs use it for
// both content digests and signatures; the verifier must accept it.
const sigAlgRSA512 uint32 = 0x0104

// V2VerifyOutcome describes a verified v2/v3 block.
type V2VerifyOutcome struct {
	V2            bool   // a valid v2 signer block is present
	V3            bool   // a valid v3 signer block is present
	SignerSHA256  string // hex SHA-256 of the signer certificate
	SignerCertDER []byte // DER of the signer certificate (same signer for v2 and v3)
	MinSDK        uint32 // v3 minSdkVersion (0 when no v3 block)
}

// contentDigests holds the top-level chunked content digest under each hash
// function the verifier accepts.
type contentDigests struct {
	sha256 [32]byte
	sha512 [64]byte
}

// VerifyV2V3Offline verifies the v2/v3 signing block of apkPath.
func VerifyV2V3Offline(apkPath string) (*V2VerifyOutcome, error) {
	l, err := parseAPKLayout(apkPath)
	if err != nil {
		return nil, err
	}
	return verifyV2V3Layout(l)
}

func verifyV2V3Layout(l *zipLayout) (*V2VerifyOutcome, error) {
	bs, blen, ok := l.signingBlockRange()
	if !ok {
		return nil, fmt.Errorf("apksig: no APK Signing Block")
	}
	// Sections for digest: head, cd, eocd-with-cdOff-at-block-start.
	head := l.data[:bs]
	cd := l.data[l.cdOff : l.cdOff+l.cdSize]
	eocd := l.data[l.eocdOff:]
	eocdDigest := append([]byte(nil), eocd...)
	binary.LittleEndian.PutUint32(eocdDigest[16:], bs)
	want := contentDigestsV2(head, cd, eocdDigest)
	out := &V2VerifyOutcome{}
	// Walk pairs: [u64 size][u32 id][value] ... [u64 size][magic].
	pos := uint64(bs) + 8
	endPairs := uint64(bs) + uint64(blen) - 24
	for pos < endPairs {
		if endPairs-pos < 12 {
			return nil, fmt.Errorf("apksig: truncated signing-block pair")
		}
		size := binary.LittleEndian.Uint64(l.data[pos : pos+8])
		id := binary.LittleEndian.Uint32(l.data[pos+8 : pos+12])
		if size < 4 || size > endPairs-pos-8 {
			return nil, fmt.Errorf("apksig: corrupt signing-block pair")
		}
		val := l.data[pos+12 : pos+8+size]
		switch id {
		case apkSigV2ID, apkSigV3ID:
			if id == apkSigV2ID && out.V2 || id == apkSigV3ID && out.V3 {
				return nil, fmt.Errorf("apksig: duplicate %s signer block", schemeName(id))
			}
			fp, minSdk, signerDER, err := verifySignerBlock(val, id == apkSigV3ID, want)
			if err != nil {
				return nil, fmt.Errorf("apksig: scheme %s invalid: %w", schemeName(id), err)
			}
			if out.SignerSHA256 == "" {
				out.SignerSHA256 = fp
				out.SignerCertDER = signerDER
			} else if out.SignerSHA256 != fp {
				return nil, fmt.Errorf("apksig: v2/v3 signers differ")
			}
			if id == apkSigV2ID {
				out.V2 = true
			} else {
				out.V3 = true
				out.MinSDK = minSdk
			}
		}
		pos += 8 + size
	}
	if !out.V2 && !out.V3 {
		return nil, fmt.Errorf("apksig: no v2/v3 signer block present")
	}
	return out, nil
}

func schemeName(id uint32) string {
	if id == apkSigV3ID {
		return "v3"
	}
	return "v2"
}

// contentDigestsV2 computes the chunked content digest of the three protected
// sections under SHA-256 and SHA-512. The signing path keeps using
// contentDigestV2, which covers the SHA-256 case only.
func contentDigestsV2(beforeCD, centralDir, eocdForDigest []byte) contentDigests {
	sections := [][]byte{beforeCD, centralDir, eocdForDigest}
	var out contentDigests
	copy(out.sha256[:], chunkedDigest(sha256.New, sections))
	copy(out.sha512[:], chunkedDigest(sha512.New, sections))
	return out
}

// chunkedDigest implements the APK Signing Scheme v2 content digest: every
// 1 MiB chunk is hashed as H(0xa5 || len || chunk), and the top-level hash
// covers H(0x5a || chunk count || chunk digests...).
func chunkedDigest(newHash func() hash.Hash, sections [][]byte) []byte {
	chunks := uint32(0)
	for _, s := range sections {
		chunks += uint32((len(s) + v2ChunkSize - 1) / v2ChunkSize)
	}
	top := newHash()
	top.Write([]byte{0x5A})
	var cnt [4]byte
	binary.LittleEndian.PutUint32(cnt[:], chunks)
	top.Write(cnt[:])
	for _, s := range sections {
		for pos := 0; pos < len(s); {
			n := len(s) - pos
			if n > v2ChunkSize {
				n = v2ChunkSize
			}
			part := newHash()
			part.Write([]byte{0xA5})
			var lb [4]byte
			binary.LittleEndian.PutUint32(lb[:], uint32(n))
			part.Write(lb[:])
			part.Write(s[pos : pos+n])
			top.Write(part.Sum(nil))
			pos += n
		}
	}
	return top.Sum(nil)
}

// digestRecordMatches checks a [u32 length][digest] body against want.
func digestRecordMatches(body, want []byte) bool {
	if len(body) < 4 {
		return false
	}
	dlen := binary.LittleEndian.Uint32(body[0:4])
	return uint64(dlen)+4 == uint64(len(body)) && bytes.Equal(body[4:], want)
}

// verifySignedDataPKCS1 checks an RSASSA-PKCS1-v1_5 signature over signed-data
// using the hash implied by the APK signature algorithm ID. Other algorithms
// are reported as not verified rather than as errors, so a block with several
// signatures is accepted as long as one of them checks out.
func verifySignedDataPKCS1(pub *rsa.PublicKey, alg uint32, signedData, sig []byte) bool {
	switch alg {
	case sigAlgRSA256:
		h := sha256.Sum256(signedData)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig) == nil
	case sigAlgRSA512:
		h := sha512.Sum512(signedData)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA512, h[:], sig) == nil
	}
	return false
}

// verifySignerBlock checks one signer pair value against the content digest.
func verifySignerBlock(val []byte, isV3 bool, want contentDigests) (fp string, minSdk uint32, signerDER []byte, err error) {
	if len(val) < 8 {
		return "", 0, nil, fmt.Errorf("truncated signer value")
	}
	total := binary.LittleEndian.Uint32(val[0:4])
	signerLen := binary.LittleEndian.Uint32(val[4:8])
	if uint64(total)+4 != uint64(len(val)) || uint64(signerLen)+4 != uint64(total) {
		return "", 0, nil, fmt.Errorf("bad signer framing")
	}
	signer := val[8 : 8+signerLen]
	p := 0
	rd := func(n int) ([]byte, error) {
		if n < 0 || n > len(signer)-p {
			return nil, fmt.Errorf("truncated signer")
		}
		b := signer[p : p+n]
		p += n
		return b, nil
	}
	sdLenBytes, err := rd(4)
	if err != nil {
		return "", 0, nil, err
	}
	sdLen := binary.LittleEndian.Uint32(sdLenBytes)
	sd, err := rd(int(sdLen))
	if err != nil {
		return "", 0, nil, fmt.Errorf("signed-data: %w", err)
	}
	var outerMinSDK, outerMaxSDK uint32
	if isV3 {
		sdkRange, err := rd(8)
		if err != nil {
			return "", 0, nil, fmt.Errorf("v3 SDK range: %w", err)
		}
		outerMinSDK = binary.LittleEndian.Uint32(sdkRange[:4])
		outerMaxSDK = binary.LittleEndian.Uint32(sdkRange[4:])
		if outerMinSDK > outerMaxSDK || outerMaxSDK > v3MaxSDK {
			return "", 0, nil, fmt.Errorf("invalid v3 SDK range")
		}
	}
	sigsLenBytes, err := rd(4)
	if err != nil {
		return "", 0, nil, err
	}
	sigsLen := binary.LittleEndian.Uint32(sigsLenBytes)
	sigs, err := rd(int(sigsLen))
	if err != nil {
		return "", 0, nil, fmt.Errorf("signatures: %w", err)
	}
	pubLenBytes, err := rd(4)
	if err != nil {
		return "", 0, nil, err
	}
	pubLen := binary.LittleEndian.Uint32(pubLenBytes)
	pubDER, err := rd(int(pubLen))
	if err != nil {
		return "", 0, nil, fmt.Errorf("public key: %w", err)
	}
	if p != len(signer) {
		return "", 0, nil, fmt.Errorf("trailing signer data")
	}
	// Parse signed-data.
	q := 0
	qu32 := func() (uint32, error) {
		if q+4 > len(sd) {
			return 0, fmt.Errorf("truncated signed-data")
		}
		v := binary.LittleEndian.Uint32(sd[q : q+4])
		q += 4
		return v, nil
	}
	digestsLen, err := qu32()
	if err != nil {
		return "", 0, nil, err
	}
	if uint64(digestsLen) > uint64(len(sd)-q) {
		return "", 0, nil, fmt.Errorf("digests overrun")
	}
	digests := sd[q : q+int(digestsLen)]
	q += int(digestsLen)
	matched := false
	for r := 0; r < len(digests); {
		if len(digests)-r < 4 {
			return "", 0, nil, fmt.Errorf("truncated digest record")
		}
		recLen := binary.LittleEndian.Uint32(digests[r : r+4])
		if uint64(recLen) > uint64(len(digests)-r-4) || recLen < 8 {
			return "", 0, nil, fmt.Errorf("bad digest record")
		}
		alg := binary.LittleEndian.Uint32(digests[r+4 : r+8])
		body := digests[r+8 : r+4+int(recLen)]
		switch alg {
		case sigAlgRSA256:
			matched = matched || digestRecordMatches(body, want.sha256[:])
		case sigAlgRSA512:
			matched = matched || digestRecordMatches(body, want.sha512[:])
		}
		r += 4 + int(recLen)
	}
	if !matched {
		return "", 0, nil, fmt.Errorf("content digest mismatch")
	}
	certsLen, err := qu32()
	if err != nil {
		return "", 0, nil, err
	}
	if uint64(certsLen) > uint64(len(sd)-q) {
		return "", 0, nil, fmt.Errorf("certs overrun")
	}
	certs := sd[q : q+int(certsLen)]
	q += int(certsLen)
	if len(certs) < 4 {
		return "", 0, nil, fmt.Errorf("no certificates")
	}
	certLen := binary.LittleEndian.Uint32(certs[0:4])
	if uint64(certLen) > uint64(len(certs)-4) {
		return "", 0, nil, fmt.Errorf("certificate overrun")
	}
	signerDER = certs[4 : 4+int(certLen)]
	cert, err := x509.ParseCertificate(signerDER)
	if err != nil {
		return "", 0, nil, fmt.Errorf("bad certificate: %w", err)
	}
	if isV3 {
		minSdk, err = qu32()
		if err != nil {
			return "", 0, nil, fmt.Errorf("v3 minSdk: %w", err)
		}
		maxSDK, err := qu32()
		if err != nil {
			return "", 0, nil, fmt.Errorf("v3 maxSdk: %w", err)
		}
		if minSdk != outerMinSDK || maxSDK != outerMaxSDK {
			return "", 0, nil, fmt.Errorf("v3 SDK range differs from signed-data")
		}
	}
	attrsLen, err := qu32()
	if err != nil {
		return "", 0, nil, fmt.Errorf("additional attributes: %w", err)
	}
	// Bytes after the attribute list are tolerated: they are inside signed-data,
	// so the signature below still covers them and no forgery window opens.
	if uint64(attrsLen) > uint64(len(sd)-q) {
		return "", 0, nil, fmt.Errorf("bad additional attributes framing")
	}
	// Public key must match the certificate.
	pub, err := x509.ParsePKIXPublicKey(pubDER)
	if err != nil {
		return "", 0, nil, fmt.Errorf("bad public key: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return "", 0, nil, fmt.Errorf("public key is not RSA")
	}
	certRSA, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || certRSA.N.Cmp(rsaPub.N) != 0 || certRSA.E != rsaPub.E {
		return "", 0, nil, fmt.Errorf("public key does not match certificate")
	}
	// Verify at least one RSA PKCS#1 signature (SHA-256 or SHA-512) over signed-data.
	verified := false
	for r := 0; r < len(sigs); {
		if len(sigs)-r < 4 {
			return "", 0, nil, fmt.Errorf("truncated signature record")
		}
		recLen := binary.LittleEndian.Uint32(sigs[r : r+4])
		if uint64(recLen) > uint64(len(sigs)-r-4) || recLen < 8 {
			return "", 0, nil, fmt.Errorf("bad signature record")
		}
		alg := binary.LittleEndian.Uint32(sigs[r+4 : r+8])
		body := sigs[r+8 : r+4+int(recLen)]
		if len(body) >= 4 {
			slen := binary.LittleEndian.Uint32(body[0:4])
			if int(slen)+4 == len(body) && verifySignedDataPKCS1(rsaPub, alg, sd, body[4:]) {
				verified = true
			}
		}
		r += 4 + int(recLen)
	}
	if !verified {
		return "", 0, nil, fmt.Errorf("no valid RSA PKCS#1 signature over signed-data")
	}
	sum := sha256.Sum256(signerDER)
	return hex.EncodeToString(sum[:]), minSdk, signerDER, nil
}
