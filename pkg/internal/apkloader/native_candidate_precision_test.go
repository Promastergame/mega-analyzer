package apkloader

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

const (
	fixtureNativeProvider = "AKIA1B2C3D4E5F6G7H8J"
	// Split literal: synthetic fixture shaped like a Slack token would
	// trip GitHub push protection as a contiguous string.
	fixtureNativeSlack    = "xox" + "b-204817256091-872604153927-Vq7aX2fPm4R8n0ykJ6"
	fixtureNativeAssigned = "Qzx0Y5JHxM9n4Wqz7rD3"
	fixtureNativeWeak     = "auth_token_Vq7aX2fPm4R8n0ykJ6"
)

func TestNativeELFSecretCandidatesRequireLiteralEvidence(t *testing.T) {
	data := nativeELFFixture(nil, []byte(strings.Join([]string{
		"_ZN3net17get_api_key_valueEv",
		"Java_org_test_Token_loadSecret",
		"store::credential_token::get",
		"CredentialManager.status.cc",
		"key-operation-metadata",
		"api_key=%14$s",
		"api_key=%.*s",
		"?access_token={auth_value}&id=%u",
		"&refresh_token=",
		"credential_hint{}",
		"m_AccountRefreshToken",
		"FREE_BONUS_GAME_TOKENS",
		"Lfixture/TokenProvider;",
		"(Lfixture/Token;)Ljava/lang/String;",
		"access_token=:access_token",
		`token="[ENV_ACCESS_TOKEN]"`,
		`"apiKey": "` + fixtureNativeAssigned + `"`,
		"access_token=" + fixtureNativeProvider,
		fixtureNativeProvider,
		"Authorization: Bearer " + fixtureNativeSlack,
		fixtureNativeWeak,
	}, "\x00")+"\x00"))
	findings := NativeSecretFindings(data, "libfixture.so", true, false)
	want := map[string]types.Severity{
		fixtureNativeProvider: types.SeverityHigh,
		fixtureNativeSlack:    types.SeverityHigh,
		fixtureNativeAssigned: types.SeverityMedium,
		fixtureNativeWeak:     types.SeverityLow,
	}
	for _, hit := range findings {
		severity, ok := want[hit.PayloadFull]
		if !ok || hit.Severity != severity || hit.Payload == hit.PayloadFull {
			t.Errorf("unexpected native credential candidate: %+v", hit)
		}
		delete(want, hit.PayloadFull)
	}
	if len(want) != 0 {
		t.Fatalf("lost expected native credentials: %v", want)
	}
}

func TestNativeELFLiteralAssignmentUpgradesUnstructuredCandidate(t *testing.T) {
	data := nativeELFFixture(nil, []byte(fixtureNativeWeak+"\x00API_KEY="+fixtureNativeWeak+"\x00"))
	findings := NativeSecretFindings(data, "libfixture.so", true, false)
	if len(findings) != 1 || findings[0].Severity != types.SeverityMedium ||
		findings[0].PayloadFull != fixtureNativeWeak || !strings.Contains(findings[0].Reason, "literal value") {
		t.Fatalf("structured occurrence did not supersede unstructured candidate: %+v", findings)
	}
}

func TestNativeUnstructuredSeverityUnchangedOutsideELF(t *testing.T) {
	data := []byte("MZ\x00" + fixtureNativeWeak + "\x00")
	findings := NativeSecretFindings(data, "fixture.dll", true, false)
	if len(findings) != 1 || findings[0].Severity != types.SeverityHigh || findings[0].PayloadFull != fixtureNativeWeak {
		t.Fatalf("non-ELF classifier severity changed: %+v", findings)
	}
}

func TestAPKNativeExtractionPrecision(t *testing.T) {
	// Exercise the APK extractor's native entry point with a synthetic ARM64
	// ELF only. No APK or separately supplied sample is needed.
	dir := filepath.Join(t.TempDir(), "lib", "arm64-v8a")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "libfixture.so")
	rodata := "CheckSum\x00CheckSuccess\x00CheckSubGlyph\x00/system/bin/success\x00CheckSu\x00/system/xbin/su\x00" +
		"api_key=%1$s\x00" + fixtureNativeProvider + "\x00" + fixtureNativeWeak + "\x00"
	if err := os.WriteFile(path, nativeELFFixture(nil, []byte(rodata)), 0600); err != nil {
		t.Fatal(err)
	}
	extractor := NewExtractor()
	extractor.analyzeNativeSo(path)
	rootMarkers := map[string]bool{"CheckSu": false, "/system/xbin/su": false}
	secretSeverities := map[string]types.Severity{
		maskNativeSecret(fixtureNativeProvider): types.SeverityHigh,
		maskNativeSecret(fixtureNativeWeak):     types.SeverityLow,
	}
	for _, f := range extractor.Findings {
		if slices.Contains(f.Stages, "protection_string") && strings.Contains(f.Reason, "[root]") {
			if _, ok := rootMarkers[f.Payload]; !ok || f.Severity != types.SeverityInfo {
				t.Errorf("unexpected root finding: %+v", f)
			}
			rootMarkers[f.Payload] = true
		}
		if slices.Contains(f.Stages, "native-id: str-/system/bin/su") {
			t.Errorf("success path was reported as an su binary: %+v", f)
		}
		if slices.Contains(f.Stages, "llmkeys") {
			want, ok := secretSeverities[f.Payload]
			if !ok || f.Severity != want || f.PayloadFull != "" {
				t.Errorf("unexpected APK native classifier finding: %+v", f)
			}
			delete(secretSeverities, f.Payload)
		}
	}
	if !rootMarkers["CheckSu"] || !rootMarkers["/system/xbin/su"] || len(secretSeverities) != 0 {
		t.Fatalf("root or credential evidence lost: roots=%v, missing secrets=%v", rootMarkers, secretSeverities)
	}
}
