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
	"io"
	"os"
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

// VerifyV2V3Offline verifies the v2/v3 signing block of apkPath. It
// streams the protected sections through the chunked digest instead of
// loading the whole archive into memory, so APK size alone never decides
// whether verification is attempted (the previous whole-file path was
// gated at 128 MiB by the signing inspector).
func VerifyV2V3Offline(apkPath string) (*V2VerifyOutcome, error) {
	f, err := os.Open(apkPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("apksig: not a regular file")
	}
	return verifyV2V3Stream(f, st.Size())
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

// ── Streaming verification (bounded memory for arbitrarily large APKs) ──────

type zipLayoutStream struct {
	src     io.ReaderAt
	size    int64
	cdOff   int64
	cdSize  int64
	eocdOff int64
}

func parseAPKLayoutStream(src io.ReaderAt, size int64) (*zipLayoutStream, error) {
	if size < 22 {
		return nil, fmt.Errorf("apksig: not a zip archive")
	}
	tailLen := min(size, 65557+22)
	tail := make([]byte, tailLen)
	if _, err := src.ReadAt(tail, size-tailLen); err != nil {
		return nil, err
	}
	eocd := -1
	for i := len(tail) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:]) == 0x06054b50 {
			eocd = i
			break
		}
	}
	if eocd < 0 {
		return nil, fmt.Errorf("apksig: end-of-central-directory not found")
	}
	diskEntries := binary.LittleEndian.Uint16(tail[eocd+8:])
	totalEntries := binary.LittleEndian.Uint16(tail[eocd+10:])
	cdSize := binary.LittleEndian.Uint32(tail[eocd+12:])
	cdOff := binary.LittleEndian.Uint32(tail[eocd+16:])
	commentLen := binary.LittleEndian.Uint16(tail[eocd+20:])
	if diskEntries == 0xFFFF || totalEntries == 0xFFFF || cdSize == 0xFFFFFFFF || cdOff == 0xFFFFFFFF {
		return nil, fmt.Errorf("apksig: zip64 archives need apksigner")
	}
	eocdOff := size - tailLen + int64(eocd)
	if eocdOff+22+int64(commentLen) != size {
		return nil, fmt.Errorf("apksig: trailing data after end-of-central-directory")
	}
	if int64(cdOff)+int64(cdSize) > eocdOff {
		return nil, fmt.Errorf("apksig: central directory overruns its container")
	}
	return &zipLayoutStream{src: src, size: size, cdOff: int64(cdOff), cdSize: int64(cdSize), eocdOff: eocdOff}, nil
}

func (l *zipLayoutStream) signingBlockRange() (int64, int64, bool) {
	if l.cdOff < 32 || l.cdOff > l.size {
		return 0, 0, false
	}
	var footer [24]byte
	if _, err := l.src.ReadAt(footer[:], l.cdOff-24); err != nil {
		return 0, 0, false
	}
	if string(footer[8:]) != apkSigMagic {
		return 0, 0, false
	}
	size := binary.LittleEndian.Uint64(footer[:8])
	if size < 24 || size > uint64(l.cdOff)-8 {
		return 0, 0, false
	}
	blockStart := int64(uint64(l.cdOff) - 8 - size)
	var hdr [8]byte
	if _, err := l.src.ReadAt(hdr[:], blockStart); err != nil || binary.LittleEndian.Uint64(hdr[:]) != size {
		return 0, 0, false
	}
	return blockStart, int64(8 + size), true
}

type digestSection struct {
	src    io.ReaderAt
	off    int64
	length int64
}

func chunkedDigestsStream(sections []digestSection, eocdForDigest []byte) contentDigests {
	all := append(append([]digestSection(nil), sections...),
		digestSection{src: bytes.NewReader(eocdForDigest), length: int64(len(eocdForDigest))})
	var chunks uint32
	for _, s := range all {
		if s.length > 0 {
			chunks += uint32((s.length + v2ChunkSize - 1) / v2ChunkSize)
		}
	}
	top256 := sha256.New()
	top512 := sha512.New()
	for _, top := range []hash.Hash{top256, top512} {
		top.Write([]byte{0x5A})
		var cnt [4]byte
		binary.LittleEndian.PutUint32(cnt[:], chunks)
		top.Write(cnt[:])
	}
	buf := make([]byte, v2ChunkSize)
	for _, s := range all {
		sr := io.NewSectionReader(s.src, s.off, s.length)
		for {
			n, err := io.ReadFull(sr, buf)
			if n > 0 {
				var lb [4]byte
				binary.LittleEndian.PutUint32(lb[:], uint32(n))
				part256 := sha256.New()
				part256.Write([]byte{0xA5})
				part256.Write(lb[:])
				part256.Write(buf[:n])
				top256.Write(part256.Sum(nil))
				part512 := sha512.New()
				part512.Write([]byte{0xA5})
				part512.Write(lb[:])
				part512.Write(buf[:n])
				top512.Write(part512.Sum(nil))
			}
			if err != nil {
				break
			}
		}
	}
	var out contentDigests
	copy(out.sha256[:], top256.Sum(nil))
	copy(out.sha512[:], top512.Sum(nil))
	return out
}

const maxSigningBlockBytes = 32 << 20

func verifyV2V3Stream(src io.ReaderAt, size int64) (*V2VerifyOutcome, error) {
	l, err := parseAPKLayoutStream(src, size)
	if err != nil {
		return nil, err
	}
	bs, blen, ok := l.signingBlockRange()
	if !ok {
		return nil, fmt.Errorf("apksig: no APK Signing Block")
	}
	if blen > maxSigningBlockBytes {
		return nil, fmt.Errorf("apksig: signing block exceeds sanity bound")
	}
	eocd := make([]byte, size-l.eocdOff)
	if _, err := src.ReadAt(eocd, l.eocdOff); err != nil {
		return nil, err
	}
	eocdDigest := append([]byte(nil), eocd...)
	binary.LittleEndian.PutUint32(eocdDigest[16:], uint32(bs))
	want := chunkedDigestsStream([]digestSection{
		{src: src, off: 0, length: bs},
		{src: src, off: l.cdOff, length: l.cdSize},
	}, eocdDigest)
	block := make([]byte, blen)
	if _, err := src.ReadAt(block, bs); err != nil {
		return nil, err
	}
	out := &V2VerifyOutcome{}
	pos := int64(8)
	endPairs := blen - 24
	for pos < endPairs {
		if endPairs-pos < 12 {
			return nil, fmt.Errorf("apksig: truncated signing-block pair")
		}
		pairSize := binary.LittleEndian.Uint64(block[pos : pos+8])
		id := binary.LittleEndian.Uint32(block[pos+8 : pos+12])
		if pairSize < 4 || pairSize > uint64(endPairs-pos-8) {
			return nil, fmt.Errorf("apksig: corrupt signing-block pair")
		}
		val := block[pos+12 : pos+8+int64(pairSize)]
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
		pos += 8 + int64(pairSize)
	}
	if !out.V2 && !out.V3 {
		return nil, fmt.Errorf("apksig: no v2/v3 signer block present")
	}
	return out, nil
}
