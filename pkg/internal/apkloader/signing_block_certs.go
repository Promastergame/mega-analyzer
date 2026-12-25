package apkloader

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"io"

	"mega-analyzer/pkg/internal/types"
)

// APK Signing Block entry IDs whose values list signer certificates.
const (
	signingBlockIDv2  = 0x7109871a
	signingBlockIDv3  = 0xf05368c0
	signingBlockIDv31 = 0x1b93ad61
	signingBlockMax   = 64 << 20
	signingBlockMagic = "APK Sig Block 42"
)

// extractSigningBlockCertificates parses signer X.509 certificates out of
// the APK Signing Block without verifying signatures. It is the fallback
// for v2/v3-only APKs (no META-INF/*.RSA) whose block verification failed
// or is unavailable: the report can then show the certificate (marked
// unverified) instead of only "signing block present".
func extractSigningBlockCertificates(source io.ReaderAt, size int64) []types.APKCertificate {
	entries, err := readSigningBlockEntries(source, size)
	if err != nil {
		return nil
	}
	byDigest := map[string]*types.APKCertificate{}
	var order []string
	add := func(der []byte, scheme string) {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return
		}
		sum := sha256.Sum256(cert.Raw)
		key := hex.EncodeToString(sum[:])
		if existing, ok := byDigest[key]; ok {
			found := false
			for _, s := range existing.Schemes {
				found = found || s == scheme
			}
			if !found {
				existing.Schemes = append(existing.Schemes, scheme)
			}
			return
		}
		entry := apkCertificateMetadata(cert, []string{scheme}, false)
		byDigest[key] = &entry
		order = append(order, key)
	}
	for _, entry := range entries {
		switch entry.id {
		case signingBlockIDv2:
			for _, der := range v2SignerCerts(entry.value) {
				add(der, "v2")
			}
		case signingBlockIDv3, signingBlockIDv31:
			for _, der := range v3SignerCerts(entry.value) {
				add(der, "v3")
			}
		}
	}
	out := make([]types.APKCertificate, 0, len(order))
	for _, key := range order {
		out = append(out, *byDigest[key])
	}
	return out
}

type signingBlockEntry struct {
	id    uint32
	value []byte
}

func readSigningBlockEntries(source io.ReaderAt, size int64) ([]signingBlockEntry, error) {
	if size < 24 {
		return nil, io.ErrUnexpectedEOF
	}
	start := max(int64(0), size-(65535+22))
	tail := make([]byte, size-start)
	if _, err := source.ReadAt(tail, start); err != nil {
		return nil, err
	}
	var cdOffset int64 = -1
	for i := len(tail) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:]) != 0x06054b50 || i+22+int(binary.LittleEndian.Uint16(tail[i+20:])) != len(tail) {
			continue
		}
		cdOffset = start + int64(i) - int64(binary.LittleEndian.Uint32(tail[i+12:]))
		break
	}
	if cdOffset < 24 {
		return nil, io.ErrUnexpectedEOF
	}
	var footer [24]byte
	if _, err := source.ReadAt(footer[:], cdOffset-24); err != nil {
		return nil, err
	}
	if string(footer[8:]) != signingBlockMagic {
		return nil, io.ErrUnexpectedEOF
	}
	blockSize := int64(binary.LittleEndian.Uint64(footer[:8]))
	if blockSize < 24 || blockSize > signingBlockMax {
		return nil, io.ErrUnexpectedEOF
	}
	blockStart := cdOffset - 8 - blockSize
	if blockStart < 0 {
		return nil, io.ErrUnexpectedEOF
	}
	block := make([]byte, blockSize+8)
	if _, err := source.ReadAt(block, blockStart); err != nil {
		return nil, err
	}
	// Layout: u64 size | entries | u64 size | magic. Entries live between
	// the leading size and the trailing (size, magic) pair.
	region := block[8 : len(block)-24]
	var entries []signingBlockEntry
	for len(region) >= 12 {
		length := binary.LittleEndian.Uint64(region[:8])
		if length < 4 || length > uint64(len(region)-8) {
			break
		}
		chunk := region[8 : 8+length]
		entries = append(entries, signingBlockEntry{
			id:    binary.LittleEndian.Uint32(chunk[:4]),
			value: chunk[4:],
		})
		region = region[8+length:]
	}
	return entries, nil
}

// lp32 reads one u32-length-prefixed field.
func lp32(data []byte, off *int) ([]byte, bool) {
	if *off+4 > len(data) {
		return nil, false
	}
	n := int(binary.LittleEndian.Uint32(data[*off:]))
	*off += 4
	if n < 0 || *off+n > len(data) {
		return nil, false
	}
	out := data[*off : *off+n]
	*off += n
	return out, true
}

func certsFromSignedData(signed []byte, v3 bool) [][]byte {
	off := 0
	if _, ok := lp32(signed, &off); !ok { // digests
		return nil
	}
	certs, ok := lp32(signed, &off)
	if !ok {
		return nil
	}
	var ders [][]byte
	coff := 0
	for coff < len(certs) {
		der, ok := lp32(certs, &coff)
		if !ok {
			break
		}
		if len(der) > 0 {
			ders = append(ders, bytes.Clone(der))
		}
	}
	return ders
}

func v2SignerCerts(value []byte) [][]byte {
	var out [][]byte
	off := 0
	signers, ok := lp32(value, &off)
	if !ok {
		return nil
	}
	soff := 0
	for soff < len(signers) {
		signer, ok := lp32(signers, &soff)
		if !ok {
			break
		}
		signedOff := 0
		signed, ok := lp32(signer, &signedOff)
		if !ok {
			continue
		}
		out = append(out, certsFromSignedData(signed, false)...)
	}
	return out
}

func v3SignerCerts(value []byte) [][]byte {
	var out [][]byte
	off := 0
	signers, ok := lp32(value, &off)
	if !ok {
		return nil
	}
	soff := 0
	for soff < len(signers) {
		signer, ok := lp32(signers, &soff)
		if !ok || len(signer) < 8 {
			break
		}
		rest := signer[8:] // minSDK, maxSDK
		signedOff := 0
		signed, ok := lp32(rest, &signedOff)
		if !ok {
			continue
		}
		out = append(out, certsFromSignedData(signed, true)...)
	}
	return out
}
