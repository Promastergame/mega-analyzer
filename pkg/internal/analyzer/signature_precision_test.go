package analyzer

import (
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestSignaturePatternRequiresPackageSigningEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method types.SmaliMethod
		want   bool
	}{
		{
			name: "HSS LMS cryptography",
			method: types.SmaliMethod{
				Invokes: []types.Invoke{
					{Class: "Lorg/bouncycastle/pqc/crypto/lms/HSSPrivateKeyParameters;", Method: "generateHSSKeyPair"},
					{Class: "Lorg/bouncycastle/pqc/crypto/lms/LMSPublicKeyParameters;", Method: "getLMSPublicKey"},
					{Class: "Ljava/security/MessageDigest;", Method: "getInstance"},
				},
			},
			want: false,
		},
		{
			name: "Android package manager checkSignatures",
			method: types.SmaliMethod{
				Invokes:    []types.Invoke{{Class: "Landroid/content/pm/PackageManager;", Method: "checkSignatures", Line: 12}},
				Conditions: []types.Condition{{}},
			},
			want: true,
		},
		{
			name: "package info signing field and digest",
			method: types.SmaliMethod{
				Invokes: []types.Invoke{
					{Class: "Landroid/content/pm/PackageManager;", Method: "getPackageInfo", Line: 8},
					{Class: "Ljava/security/MessageDigest;", Method: "getInstance", Line: 11},
				},
				FieldAccesses: []types.FieldAccess{{Class: "Landroid/content/pm/PackageInfo;", Field: "signatures", IsRead: true, Line: 9}},
			},
			want: true,
		},
		{
			name: "package info lookup alone",
			method: types.SmaliMethod{
				Invokes: []types.Invoke{{Class: "Landroid/content/pm/PackageManager;", Method: "getPackageInfo"}},
			},
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := matchSignatureVerification(&tc.method, nil, nil) != nil
			if got != tc.want {
				t.Fatalf("signature-verification match=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestAntiTamperHashRequiresPackageSigningEvidence(t *testing.T) {
	method := &types.SmaliMethod{Invokes: []types.Invoke{
		{Class: "Ljava/security/MessageDigest;", Method: "getInstance"},
		{Class: "Lorg/bouncycastle/pqc/crypto/lms/LMSSignature;", Method: "getInstance"},
	}}
	if matchAntiTamperHash(method, nil, nil) != nil {
		t.Fatal("HSS/LMS cryptographic signature API was treated as APK integrity evidence")
	}
	method.Invokes = append(method.Invokes, types.Invoke{Class: "Landroid/content/pm/PackageManager;", Method: "checkSignatures"})
	if matchAntiTamperHash(method, nil, nil) == nil {
		t.Fatal("package-manager signature check plus hashing did not match")
	}
}
