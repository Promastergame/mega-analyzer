package pipeline

import (
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

type postQuantumFamily struct {
	id    string
	label string
}

var postQuantumFamilies = []postQuantumFamily{
	{"ml_kem", "ML-KEM / Kyber"},
	{"ml_dsa", "ML-DSA / Dilithium"},
	{"slh_dsa", "SLH-DSA / SPHINCS+"},
	{"falcon", "Falcon"},
	{"hss_lms", "HSS / LMS"},
	{"hqc", "HQC"},
	{"bike", "BIKE"},
	{"ntru", "NTRU"},
	{"frodo_kem", "FrodoKEM"},
	{"classic_mceliece", "Classic McEliece"},
	{"rainbow", "Rainbow"},
}

// postQuantumCryptoCall recognizes a parsed API call, not an isolated word in
// prose or a resource file. Provider-specific calls need a PQC namespace;
// JCA calls need a constant algorithm name passed to a crypto factory.
func postQuantumCryptoCall(call cryptoInvoke, regs map[string]cryptoRegValue) (familyID, label string, ok bool) {
	raw := strings.ToLower(call.raw)
	if strings.Contains(raw, "org/bouncycastle/pqc/crypto/") {
		// The API package contains both app-facing key/signature APIs and a
		// large amount of provider-internal engine code. A package match alone
		// made every internal LMS/KEM helper look like application PQC use.
		if !isBouncyCastlePQCEntryPoint(call.classDesc) {
			return "", "", false
		}
		if family, found := postQuantumFamilyIn(raw); found {
			return family.id, family.label, true
		}
	}
	if hasPostQuantumProviderNamespace(raw) {
		if family, found := postQuantumFamilyIn(raw); found {
			return family.id, family.label, true
		}
	}
	if !isPostQuantumJCAFactory(call) {
		return "", "", false
	}
	args := call.registers
	if !strings.HasPrefix(call.opcode, "invoke-static") && len(args) > 0 {
		args = args[1:]
	}
	if len(args) == 0 {
		return "", "", false
	}
	value, exists := regs[args[0]]
	if !exists || value.kind != cryptoRegString {
		return "", "", false
	}
	if family, found := postQuantumFamilyIn(strings.ToLower(value.str)); found {
		return family.id, family.label, true
	}
	return "", "", false
}

func isBouncyCastlePQCEntryPoint(classDesc string) bool {
	name := strings.TrimSuffix(strings.TrimPrefix(classDesc, "L"), ";")
	if !strings.HasPrefix(name, "org/bouncycastle/pqc/crypto/") {
		return false
	}
	base := name
	if slash := strings.LastIndexByte(name, '/'); slash >= 0 {
		base = name[slash+1:]
	}
	switch base {
	case "MLKEMParameters", "MLKEMGenerator", "MLKEMExtractor", "MLKEMKeyPairGenerator",
		"MLKEMPublicKeyParameters", "MLKEMPrivateKeyParameters", "MLKEMKeyGenerationParameters",
		"MLDSAParameters", "MLDSASigner", "MLDSAKeyPairGenerator", "MLDSAPublicKeyParameters",
		"MLDSAPrivateKeyParameters", "MLDSAKeyGenerationParameters",
		"SLHDSAParameters", "SLHDSASigner", "SLHDSAKeyPairGenerator", "SLHDSAPublicKeyParameters",
		"SLHDSAPrivateKeyParameters", "SLHDSAKeyGenerationParameters",
		"LMSKeyPairGenerator", "HSSKeyPairGenerator", "LMSSigner", "HSSSigner",
		"LMSContextBasedSigner", "LMSContextBasedVerifier", "LMSPrivateKeyParameters",
		"HSSPrivateKeyParameters", "LMSPublicKeyParameters", "HSSPublicKeyParameters",
		"LMSParameters", "LMSKeyGenerationParameters", "HSSKeyGenerationParameters",
		"FalconKeyPairGenerator", "FalconSigner", "FalconParameters",
		"HQCKeyPairGenerator", "HQCParameters", "HQCSecretKeyParameters", "HQCPublicKeyParameters",
		"BIKEKeyPairGenerator", "BIKEParameters", "BIKEPrivateKeyParameters", "BIKEPublicKeyParameters",
		"NTRUKeyPairGenerator", "NTRUParameters", "NTRUPrivateKeyParameters", "NTRUPublicKeyParameters",
		"FrodoKEMGenerator", "FrodoKEMExtractor", "FrodoKEMKeyPairGenerator",
		"CMCEKeyPairGenerator", "CMCEParameters", "CMCEPrivateKeyParameters", "CMCEPublicKeyParameters":
		return true
	default:
		return false
	}
}

func hasPostQuantumProviderNamespace(raw string) bool {
	for _, namespace := range []string{
		"/pqc/crypto/", "org/openquantumsafe/", "org/oqs/", "liboqs/",
	} {
		if strings.Contains(raw, namespace) {
			return true
		}
	}
	return false
}

func isPostQuantumJCAFactory(call cryptoInvoke) bool {
	if call.method != "getInstance" {
		return false
	}
	switch call.classDesc {
	case "Ljava/security/KeyPairGenerator;", "Ljava/security/KeyFactory;", "Ljava/security/Signature;",
		"Ljavax/crypto/Cipher;", "Ljavax/crypto/KEM;":
		return true
	default:
		return false
	}
}

func postQuantumFamilyIn(value string) (postQuantumFamily, bool) {
	normalized := strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, value)

	var id string
	switch {
	case strings.Contains(normalized, "mlkem"), strings.Contains(normalized, "kyber"):
		id = "ml_kem"
	case strings.Contains(normalized, "mldsa"), strings.Contains(normalized, "dilithium"):
		id = "ml_dsa"
	case strings.Contains(normalized, "slhdsa"), strings.Contains(normalized, "sphincs"):
		id = "slh_dsa"
	case strings.Contains(normalized, "falcon"):
		id = "falcon"
	case strings.Contains(normalized, "hss"), strings.Contains(normalized, "lms"):
		id = "hss_lms"
	case strings.Contains(normalized, "mceliece"):
		id = "classic_mceliece"
	case strings.Contains(normalized, "frodo"):
		id = "frodo_kem"
	case strings.Contains(normalized, "hqc"):
		id = "hqc"
	case strings.Contains(normalized, "bike"):
		id = "bike"
	case strings.Contains(normalized, "ntru"):
		id = "ntru"
	case strings.Contains(normalized, "rainbow"):
		id = "rainbow"
	default:
		return postQuantumFamily{}, false
	}
	for _, family := range postQuantumFamilies {
		if family.id == id {
			return family, true
		}
	}
	return postQuantumFamily{}, false
}

func markPostQuantumCryptoObservation(match *types.Match, familyID, description string) {
	family, _ := postQuantumFamilyIn(familyID)
	match.Category = types.CategoryCryptoObservation
	match.Severity = types.SeverityInfo
	match.IsCritical = false
	match.Score = 2
	match.ReasonForSeverity = "A post-quantum crypto API call is present; runtime use, protocol negotiation, hybrid configuration and security posture are not established."
	if match.Metadata == nil {
		match.Metadata = make(map[string]string)
	}
	match.Metadata["rule_id"] = "android.crypto.post_quantum." + family.id
	match.Metadata["finding_kind"] = "inventory"
	match.Metadata["title"] = "Post-quantum cryptography API reference: " + family.label
	match.Metadata["detector"] = "vuln_crypto"
	match.Metadata["pqc_library"] = postQuantumCryptoLibrary(match.Pattern)
	match.Explanation = &finding.Explanation{Status: "observation", Summary: description,
		Limitations: []string{"A static API call does not establish that the code executes, that the algorithm is negotiated by a network protocol, or that the deployment is quantum-resistant end to end."},
		NextChecks:  []string{"Identify the provider and algorithm parameters, then trace the call into key generation, encapsulation or signing and any hybrid protocol configuration."}}
}

func postQuantumCryptoLibrary(reference string) string {
	value := strings.ToLower(reference)
	switch {
	case strings.Contains(value, "org/bouncycastle/pqc/"):
		return "BouncyCastle PQC"
	case strings.Contains(value, "org/openquantumsafe/"):
		return "Open Quantum Safe"
	case strings.Contains(value, "org/oqs/"):
		return "OQS"
	case strings.Contains(value, "liboqs/"):
		return "liboqs"
	case strings.Contains(value, "java/security/") || strings.Contains(value, "javax/crypto/"):
		return "JCA provider"
	default:
		return "PQC provider"
	}
}
