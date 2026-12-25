package report

import (
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"mega-analyzer/pkg/internal/types"
)

const apkSigningTitleEN = "APK signing certificates"
const apkSigningTitleRU = "Сертификаты подписи APK"

type apkSigningSchemeEvidence struct {
	scheme   string
	verified bool
}

type apkSigningCertificateGroup struct {
	certificate types.APKCertificate
	integrity   []apkSigningSchemeEvidence
}

// Group only an identified certificate. v1 extraction and v2/v3 verification
// commonly report the same signer separately; integrity belongs to the scheme,
// while neither result authenticates the publisher.
func groupAPKSigningCertificates(certificates []types.APKCertificate) []apkSigningCertificateGroup {
	var groups []apkSigningCertificateGroup
	byDigest := make(map[string]int)
	for _, cert := range certificates {
		digest := strings.ToLower(strings.TrimSpace(cert.SHA256))
		index, found := byDigest[digest]
		if digest == "" || !found {
			index = len(groups)
			copyCert := cert
			copyCert.Schemes = nil
			groups = append(groups, apkSigningCertificateGroup{certificate: copyCert})
			if digest != "" {
				byDigest[digest] = index
			}
		}
		group := &groups[index]
		group.certificate.SelfSigned = group.certificate.SelfSigned || cert.SelfSigned
		schemes := cert.Schemes
		if len(schemes) == 0 {
			schemes = []string{""}
		}
		for _, scheme := range schemes {
			entry := apkSigningSchemeEvidence{scheme: scheme, verified: cert.Verified}
			seen := false
			for _, existing := range group.integrity {
				seen = seen || existing == entry
			}
			if !seen {
				group.integrity = append(group.integrity, entry)
			}
			if scheme != "" {
				seen = false
				for _, existing := range group.certificate.Schemes {
					seen = seen || existing == scheme
				}
				if !seen {
					group.certificate.Schemes = append(group.certificate.Schemes, scheme)
				}
			}
		}
	}
	for i := range groups {
		sort.Strings(groups[i].certificate.Schemes)
		sort.SliceStable(groups[i].integrity, func(a, b int) bool { return groups[i].integrity[a].scheme < groups[i].integrity[b].scheme })
	}
	return groups
}

func apkGroupedIntegrity(lang Language, group apkSigningCertificateGroup) string {
	var statuses []string
	for _, entry := range group.integrity {
		status := apkCertificateEvidence(lang, types.APKCertificate{Verified: entry.verified})
		if entry.scheme != "" {
			status = entry.scheme + ": " + status
		}
		statuses = append(statuses, status)
	}
	return strings.Join(statuses, "; ")
}

func apkCertificateEvidence(lang Language, cert types.APKCertificate) string {
	if cert.Verified {
		return lang.pick("Valid", "Действительна")
	}
	return lang.pick("Unverified (certificate extracted)", "Не проверена (сертификат извлечён)")
}

func apkPublisherEvidence(lang Language, cert types.APKCertificate) string {
	if cert.SelfSigned {
		return lang.pick("Self-signed / Unverified", "Самоподписанный / Издатель не проверен")
	}
	return lang.pick("Unverified", "Издатель не проверен")
}

func signingBlockUnverified(lang Language) string {
	return lang.pick("The analyzer detected an APK Signing Block without verifying its signature.",
		"Анализатор обнаружил APK Signing Block. Подпись этого блока не подтверждена.")
}

func apkSigningIOCSource(info *types.APKSigningInfo, stageSource string) string {
	const label = "APK signing certificate"
	if info.Source != "" {
		return info.Source + "!/" + label
	}
	if stageSource != "" {
		return stageSource + "!/" + label
	}
	return label
}

func apkStageSigning(lang Language, info *types.APKSigningInfo) string {
	if info == nil {
		return ""
	}
	if info.Unsigned {
		return lang.pick("Unsigned APK", "APK не подписан")
	}
	var statuses []string
	for _, group := range groupAPKSigningCertificates(info.Certificates) {
		statuses = append(statuses, "SHA-256 "+group.certificate.SHA256+"; "+apkGroupedIntegrity(lang, group))
	}
	if info.SigningBlockUnverified {
		statuses = append(statuses, lang.pick("APK Signing Block unverified", "APK Signing Block не проверен"))
	}
	if info.InspectionIncomplete {
		statuses = append(statuses, lang.pick("Signing inspection incomplete", "Проверка подписи неполная"))
	}
	if len(statuses) == 0 {
		return lang.pick("Signing material present; no certificate extracted", "Материал подписи присутствует; сертификат не извлечён")
	}
	return strings.Join(statuses, "; ")
}

// certKeyDescription renders the signer key metadata MobSF shows next to
// the fingerprints: algorithm family, size and signature algorithm, e.g.
// "RSA · 4096-bit · SHA256WithRSA". Empty when the metadata is unknown.
func certKeyDescription(cert types.APKCertificate) string {
	var parts []string
	if cert.PublicKeyAlgorithm != "" {
		parts = append(parts, cert.PublicKeyAlgorithm)
	}
	if cert.KeySizeBits > 0 {
		parts = append(parts, fmt.Sprintf("%d-bit", cert.KeySizeBits))
	}
	if cert.SignatureAlgorithm != "" {
		parts = append(parts, cert.SignatureAlgorithm)
	}
	return strings.Join(parts, " · ")
}

// weakSigningNotes flags obsolete signature algorithms and undersized
// keys (SHA1withRSA / MD5, RSA < 2048-bit) — the checks MobSF raises as
// HIGH cert findings. Digest fingerprints above are identifiers, never
// verification; these notes describe the signer's own cryptography.
func weakSigningNotes(lang Language, cert types.APKCertificate) []string {
	var notes []string
	alg := cert.SignatureAlgorithm
	upper := strings.ToUpper(alg)
	if strings.Contains(upper, "SHA1") || strings.Contains(upper, "MD5") {
		notes = append(notes, lang.pick("Weak signature algorithm: "+alg+" (SHA-1/MD5 signatures are forgeable; expect rejection on modern Android)",
			"Слабый алгоритм подписи: "+alg+" (подписи на SHA-1/MD5 подделываемы и отклоняются современным Android)"))
	}
	if cert.KeySizeBits > 0 {
		weak := (strings.EqualFold(cert.PublicKeyAlgorithm, "RSA") && cert.KeySizeBits < 2048) ||
			(strings.EqualFold(cert.PublicKeyAlgorithm, "ECDSA") && cert.KeySizeBits < 256)
		if weak {
			notes = append(notes, lang.pick(fmt.Sprintf("Weak key: %s %d-bit (minimum expected: RSA 2048 / ECDSA 256)", cert.PublicKeyAlgorithm, cert.KeySizeBits),
				fmt.Sprintf("Слабый ключ: %s %d бит (минимум: RSA 2048 / ECDSA 256)", cert.PublicKeyAlgorithm, cert.KeySizeBits)))
		}
	}
	return notes
}

func publisherIdentityLimit(lang Language) string {
	return lang.pick("Certificate subject text is supplied by the signer. A verified signature proves control of the key, not the named publisher's identity. Compare the certificate SHA-256 with a trusted publisher reference.",
		"Имя в сертификате задаёт подписант. Проверенная подпись подтверждает владение ключом, но не принадлежность ключа указанному издателю. Для проверки издателя сравните SHA-256 сертификата с доверенным эталоном.")
}

func (r *HTMLReporter) buildAPKSigning(sb htmlWriter, info *types.APKSigningInfo) {
	if info == nil {
		return
	}
	lang := r.mdOpts.Language
	fmt.Fprintf(sb, `<details class="recovered-analysis" id="apk-signing"><summary><strong>%s</strong></summary>`, lang.pick(apkSigningTitleEN, apkSigningTitleRU))
	fmt.Fprintf(sb, `<p>%s</p>`, publisherIdentityLimit(lang))
	if info.Source != "" {
		fmt.Fprintf(sb, `<p>%s: <code>%s</code></p>`, lang.pick("Audited APK in split archive", "Проверенный APK в архиве сплитов"), html.EscapeString(info.Source))
	}
	if info.Unsigned {
		fmt.Fprintf(sb, `<p><strong>%s</strong></p>`, lang.pick("Unsigned APK: no v1/v2/v3 signing material detected.", "APK не подписан: материал подписи v1/v2/v3 отсутствует."))
	}
	if len(info.Certificates) > 0 {
		fmt.Fprintf(sb, `<div class="recovery-table"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>`,
			lang.pick("Certificate subject", "Субъект сертификата"), lang.pick("Validity (UTC)", "Срок действия (UTC)"),
			lang.pick("Fingerprints", "Отпечатки"), lang.pick("Scheme", "Схема"), lang.pick("Signature integrity", "Целостность подписи"), lang.pick("Publisher", "Издатель"))
		for _, group := range groupAPKSigningCertificates(info.Certificates) {
			cert := group.certificate
			keyLine := ""
			if desc := certKeyDescription(cert); desc != "" {
				keyLine = "<br>" + html.EscapeString(desc)
			}
			fmt.Fprintf(sb, `<tr><td>%s</td><td>%s – %s</td><td>SHA-1 <code>%s</code><br>SHA-256 <code>%s</code>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`,
				html.EscapeString(cert.Subject), cert.NotBefore.UTC().Format(time.DateOnly), cert.NotAfter.UTC().Format(time.DateOnly),
				html.EscapeString(cert.SHA1), html.EscapeString(cert.SHA256), keyLine, html.EscapeString(strings.Join(cert.Schemes, ", ")), html.EscapeString(apkGroupedIntegrity(lang, group)), apkPublisherEvidence(lang, cert))
		}
		sb.WriteString(`</tbody></table></div>`)
		var weak []string
		for _, group := range groupAPKSigningCertificates(info.Certificates) {
			for _, note := range weakSigningNotes(lang, group.certificate) {
				weak = append(weak, note)
			}
		}
		if len(weak) > 0 {
			fmt.Fprintf(sb, `<p><strong>%s</strong></p><ul>`, lang.pick("Weak signing material", "Слабый материал подписи"))
			for _, note := range weak {
				fmt.Fprintf(sb, `<li>%s</li>`, html.EscapeString(note))
			}
			sb.WriteString(`</ul>`)
		}
	}
	if info.SigningBlockUnverified {
		fmt.Fprintf(sb, `<p>%s</p>`, signingBlockUnverified(lang))
	}
	if info.InspectionIncomplete {
		fmt.Fprintf(sb, `<p>%s</p>`, lang.pick("Signing inspection incomplete; absence of a signer was not established.", "Проверка подписи неполная; отсутствие подписанта не установлено."))
	}
	sb.WriteString(`</details>`)
}

func (r *MarkdownRenderer) renderAPKSigning(info *types.APKSigningInfo) {
	if info == nil {
		return
	}
	lang := r.opts.Language
	fmt.Fprintf(r.sb, "## %s\n\n", lang.pick(apkSigningTitleEN, apkSigningTitleRU))
	fmt.Fprintf(r.sb, "%s\n\n", publisherIdentityLimit(lang))
	if info.Source != "" {
		fmt.Fprintf(r.sb, "%s: `%s`\n\n", lang.pick("Audited APK in split archive", "Проверенный APK в архиве сплитов"), codeRecoveryMD(info.Source))
	}
	if info.Unsigned {
		fmt.Fprintf(r.sb, "**%s**\n\n", lang.pick("Unsigned APK: no v1/v2/v3 signing material detected.", "APK не подписан: материал подписи v1/v2/v3 отсутствует."))
	}
	for _, group := range groupAPKSigningCertificates(info.Certificates) {
		cert := group.certificate
		fmt.Fprintf(r.sb, "- %s · %s · %s – %s (UTC)\n  - %s: %s\n  - %s: %s\n  - SHA-1 `%s`\n  - SHA-256 `%s`\n",
			codeRecoveryMD(cert.Subject), codeRecoveryMD(strings.Join(cert.Schemes, ", ")),
			cert.NotBefore.UTC().Format(time.DateOnly), cert.NotAfter.UTC().Format(time.DateOnly), lang.pick("Signature integrity", "Целостность подписи"), apkGroupedIntegrity(lang, group), lang.pick("Publisher", "Издатель"), apkPublisherEvidence(lang, cert), codeRecoveryMD(cert.SHA1), codeRecoveryMD(cert.SHA256))
		if desc := certKeyDescription(cert); desc != "" {
			fmt.Fprintf(r.sb, "  - %s: %s\n", lang.pick("Key", "Ключ"), codeRecoveryMD(desc))
		}
		if notes := weakSigningNotes(lang, cert); len(notes) > 0 {
			fmt.Fprintf(r.sb, "  - %s: %s\n", lang.pick("Weak signing material", "Слабый материал подписи"), codeRecoveryMD(strings.Join(notes, "; ")))
		}
	}
	if info.SigningBlockUnverified {
		fmt.Fprintf(r.sb, "\n%s\n", signingBlockUnverified(lang))
	}
	if info.InspectionIncomplete {
		fmt.Fprintf(r.sb, "\n%s\n", lang.pick("Signing inspection incomplete; absence of a signer was not established.", "Проверка подписи неполная; отсутствие подписанта не установлено."))
	}
	r.sb.WriteString("\n")
}
