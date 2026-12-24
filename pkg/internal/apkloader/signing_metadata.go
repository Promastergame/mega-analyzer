package apkloader

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"mega-analyzer/pkg/internal/apkzip"
	"mega-analyzer/pkg/internal/types"
)

// InspectAPKSigning records certificates and the strength of the supporting
// evidence. A certificate inside a JAR signature block can be copied by anyone.
func InspectAPKSigning(apkPath string) *types.APKSigningInfo {
	reader, err := apkzip.OpenReader(apkPath)
	if err != nil {
		return nil
	}
	defer reader.Close()
	info := inspectAPKSigningEntries(&reader.Reader)
	if info == nil {
		return nil
	}
	// Real v1 (JAR) verification: digest chain plus PKCS#7 signature over
	// the .SF block. On success the returned signer-certificate SHA-256
	// upgrades the extracted v1 entry from "certificate extracted" to a
	// verified integrity result for that signer.
	if fingerprint, err := VerifyV1SignatureOffline(apkPath); err == nil && fingerprint != "" {
		markV1SignerVerified(info, fingerprint)
	}
	if cert, ok := verifiedAPKBlockCertificate(apkPath); ok {
		info.Certificates = append(info.Certificates, cert)
	} else {
		file, err := os.Open(apkPath)
		if err == nil {
			if stat, statErr := file.Stat(); statErr == nil {
				// Fallback for v2/v3-only APKs: extract the signer X.509
				// from the signing block itself (unverified) so the
				// report can show the certificate and its SHA-256.
				if certs := extractSigningBlockCertificates(file, stat.Size()); len(certs) > 0 {
					info.Certificates = append(info.Certificates, certs...)
				} else {
					info.SigningBlockUnverified, err = apkSigningBlockPresence(file, stat.Size())
				}
			} else {
				err = statErr
			}
			_ = file.Close()
		}
		info.InspectionIncomplete = err != nil
	}
	info.Unsigned = info.Unsigned && len(info.Certificates) == 0 && !info.SigningBlockUnverified && !info.InspectionIncomplete
	return info
}

// markV1SignerVerified upgrades the extracted v1 certificate whose SHA-256
// matches the offline-verified signer fingerprint.
func markV1SignerVerified(info *types.APKSigningInfo, fingerprint string) {
	for i := range info.Certificates {
		if strings.EqualFold(info.Certificates[i].SHA256, fingerprint) {
			info.Certificates[i].Verified = true
		}
	}
}

// InspectAPKSigningBytes preserves signing identity for a bounded, recovered
// APK without writing it to disk or borrowing its parent's certificates.
func InspectAPKSigningBytes(data []byte) *types.APKSigningInfo {
	reader, err := apkzip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	info := inspectAPKSigningEntries(reader)
	if info == nil {
		return nil
	}
	if fingerprint, err := VerifyV1SignatureBytes(data); err == nil && fingerprint != "" {
		markV1SignerVerified(info, fingerprint)
	}
	present, presenceErr := apkSigningBlockPresence(bytes.NewReader(data), int64(len(data)))
	info.SigningBlockUnverified, info.InspectionIncomplete = present, presenceErr != nil
	if present {
		if verified, err := verifyV2V3Stream(bytes.NewReader(data), int64(len(data))); err == nil {
			if cert, err := x509.ParseCertificate(verified.SignerCertDER); err == nil {
				info.Certificates = append(info.Certificates, verifiedAPKCertificateMetadata(cert, verified))
				info.SigningBlockUnverified = false
			}
		}
		if info.SigningBlockUnverified {
			if certs := extractSigningBlockCertificates(bytes.NewReader(data), int64(len(data))); len(certs) > 0 {
				info.Certificates = append(info.Certificates, certs...)
				info.SigningBlockUnverified = false
			}
		}
	}
	info.Unsigned = info.Unsigned && len(info.Certificates) == 0 && !info.SigningBlockUnverified && !info.InspectionIncomplete
	return info
}

// Test the footer at this archive's central directory. A magic byte string
// inside assets (including another signed APK) is not the outer APK's signature.
func apkSigningBlockPresence(source io.ReaderAt, size int64) (bool, error) {
	if size < 22 {
		return false, fmt.Errorf("APK EOCD unavailable")
	}
	start := max(int64(0), size-(65535+22))
	tail := make([]byte, size-start)
	if _, err := source.ReadAt(tail, start); err != nil {
		return false, err
	}
	for i := len(tail) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:]) != 0x06054b50 || i+22+int(binary.LittleEndian.Uint16(tail[i+20:])) != len(tail) {
			continue
		}
		cdSize := binary.LittleEndian.Uint32(tail[i+12:])
		if cdSize == 0xffffffff {
			return false, fmt.Errorf("ZIP64 signing inspection unsupported")
		}
		cdOffset := start + int64(i) - int64(cdSize)
		if cdOffset < 24 {
			return false, nil
		}
		var footer [24]byte
		if _, err := source.ReadAt(footer[:], cdOffset-24); err != nil {
			return false, err
		}
		return string(footer[8:]) == apkSigMagic, nil
	}
	return false, fmt.Errorf("APK EOCD unavailable")
}

func inspectAPKSigningEntries(reader *apkzip.Reader) *types.APKSigningInfo {
	entries := make(map[string]bool)
	hasManifest := false
	for _, file := range reader.File {
		if file.FileInfo().IsDir() {
			continue
		}
		if file.Name == "AndroidManifest.xml" {
			hasManifest = true
		}
		if path.Dir(strings.ToUpper(file.Name)) == "META-INF" {
			entries[strings.ToUpper(file.Name)] = true
		}
	}
	if !hasManifest {
		return nil
	}

	info := &types.APKSigningInfo{}
	hasV1Material := false
	seenV1 := make(map[string]bool)
	for _, file := range reader.File {
		if path.Dir(strings.ToUpper(file.Name)) != "META-INF" || !isV1SigBlockName(file.Name) || file.FileInfo().IsDir() {
			continue
		}
		hasV1Material = true
		sf := strings.TrimSuffix(file.Name, path.Ext(file.Name)) + ".SF"
		if !entries[strings.ToUpper(sf)] {
			continue
		}
		const maxBlock = 1 << 20
		if file.UncompressedSize64 > maxBlock {
			continue
		}
		body, err := file.Open()
		if err != nil {
			continue
		}
		raw, err := readAllLimit(body, maxBlock)
		_ = body.Close()
		if err != nil {
			continue
		}
		for _, cert := range jarCertificateMetadata(raw, seenV1) {
			info.Certificates = append(info.Certificates, cert)
		}
	}

	// v4 is a detached incremental-install signature that requires v2/v3;
	// it cannot make an APK lacking its own signing material signed.
	info.Unsigned = !hasV1Material && len(info.Certificates) == 0
	return info
}

func verifiedAPKBlockCertificate(apkPath string) (types.APKCertificate, bool) {
	// Streaming verifier: memory is bounded by chunk buffers, so archive
	// size must not gate verification (a 154 MiB APK previously skipped
	// v2/v3 verification entirely and reported its block unverified).
	if _, err := os.Stat(apkPath); err != nil {
		return types.APKCertificate{}, false
	}
	verified, err := VerifyV2V3Offline(apkPath)
	if err != nil {
		return types.APKCertificate{}, false
	}
	cert, err := x509.ParseCertificate(verified.SignerCertDER)
	if err != nil {
		return types.APKCertificate{}, false
	}
	return verifiedAPKCertificateMetadata(cert, verified), true
}

func verifiedAPKCertificateMetadata(cert *x509.Certificate, verified *V2VerifyOutcome) types.APKCertificate {
	var schemes []string
	if verified.V2 {
		schemes = append(schemes, "v2")
	}
	if verified.V3 {
		schemes = append(schemes, "v3")
	}
	return apkCertificateMetadata(cert, schemes, true)
}

func jarCertificateMetadata(raw []byte, seen map[string]bool) []types.APKCertificate {
	certificates, err := PKCS7CertificatesDER(raw)
	if err != nil {
		return nil
	}
	var metadata []types.APKCertificate
	for _, der := range certificates {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		entry := apkCertificateMetadata(cert, []string{"v1"}, false)
		if !seen[entry.SHA256] {
			seen[entry.SHA256] = true
			metadata = append(metadata, entry)
		}
	}
	return metadata
}

func apkCertificateMetadata(cert *x509.Certificate, schemes []string, verified bool) types.APKCertificate {
	legacy := sha1.Sum(cert.Raw) // Fingerprint for interoperability, never for verification.
	digest := sha256.Sum256(cert.Raw)
	keyBits := 0
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		keyBits = pub.N.BitLen()
	case *ecdsa.PublicKey:
		if pub.Curve != nil && pub.Curve.Params() != nil {
			keyBits = pub.Curve.Params().BitSize
		}
	case ed25519.PublicKey:
		keyBits = 256
	}
	return types.APKCertificate{
		Subject: cert.Subject.String(), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter,
		SHA1: hex.EncodeToString(legacy[:]), SHA256: hex.EncodeToString(digest[:]),
		Schemes: schemes, Verified: verified,
		SelfSigned:         bytes.Equal(cert.RawSubject, cert.RawIssuer) && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil,
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: cert.PublicKeyAlgorithm.String(),
		KeySizeBits:        keyBits,
	}
}
