package networkrefs

import "testing"

func TestSDKDocumentationContextDoesNotSuppressArbitraryEndpoints(t *testing.T) {
	for _, value := range []string{
		"https://developer.android.com/training/articles/direct-boot",
		"https://issuetracker.google.com/issues/new?component=413107&template=1096568",
		"https://youtrack.jetbrains.com/issue/KT-55980",
	} {
		if omit, role := ReferenceContext(value, true); omit || role == "" {
			t.Errorf("SDK documentation should remain as context reference: %s omit=%v role=%q", value, omit, role)
		}
		if omit, _ := ReferenceContext(value, false); omit {
			t.Errorf("app-owned endpoint suppressed: %s", value)
		}
	}
	if omit, role := ReferenceContext("https://bit.ly/2XFpdma", true); !omit || role != "SDK documentation reference" {
		t.Errorf("fixed SDK documentation redirect lost its existing omission: omit=%v role=%q", omit, role)
	}
	for _, value := range []string{
		"https://bit.ly/payload", "https://bit.ly/2XFpdma?data=otp",
		"https://nexus-panel.in/api/", "https://ghostx-panel-default-rtdb.firebaseio.com/",
		"https://youtrack.jetbrains.com.actor.example/issue/KT-55980",
	} {
		if omit, _ := ReferenceContext(value, true); omit {
			t.Errorf("endpoint hidden by SDK ownership: %s", value)
		}
	}
}

func TestIMAServiceReferencesRequireExactHostAndSDKNamespace(t *testing.T) {
	const source = "smali/com/google/ads/interactivemedia/v3/internal/zzlv.smali"
	for _, host := range []string{"admob-gmats.uc.r.appspot.com", "googleads.g.doubleclick.net", "imasdk.googleapis.com", "pagead2.googlesyndication.com", "www.google.com"} {
		if role := SDKServiceReferenceRole(host, source); role != IMAServiceReferenceRole {
			t.Errorf("IMA service %s lost context role: %q", host, role)
		}
		for _, path := range []string{"smali/app/Client.smali", "smali/com/google/ads/interactivemediaevil/Client.smali", "smali/androidx/media3/Client.smali"} {
			if role := SDKServiceReferenceRole(host, path); role != "" {
				t.Errorf("independent endpoint %s in %s became SDK context", host, path)
			}
		}
	}
	for _, host := range []string{"operator.uc.r.appspot.com", "imasdk.googleapis.com.actor.example", "googleads.g.doubleclick.net.evil.test", "www.google.com.evil.test"} {
		if role := SDKServiceReferenceRole(host, source); role != "" {
			t.Errorf("arbitrary host became IMA service: %s", host)
		}
	}
}

func TestIMAServiceReferencesRecognizeSiblingGoogleSDKWitnesses(t *testing.T) {
	for _, source := range []string{"smali/com/google/ads/interactivemedia/pal/zzs.smali", "smali/com/google/android/gms/internal/pal/zzbc.smali"} {
		for _, host := range []string{"admob-gmats.uc.r.appspot.com", "googleads.g.doubleclick.net", "imasdk.googleapis.com", "pagead2.googlesyndication.com", "www.google.com"} {
			if got := SDKServiceReferenceRole(host, source); got != IMAServiceReferenceRole {
				t.Errorf("PAL sibling reference %s in %s lost SDK provenance: %q", host, source, got)
			}
		}
		if got := SDKServiceReferenceRole("operator.uc.r.appspot.com", source); got != "" {
			t.Errorf("arbitrary PAL host hidden as SDK constant: %q", got)
		}
	}
	if got := SDKServiceReferenceRole("pagead2.googlesyndication.com", "smali/com/google/android/gms/ads/identifier/zza.smali"); got != IMAServiceReferenceRole {
		t.Errorf("advertising-ID pagead2 reference lost SDK provenance: %q", got)
	}
	for _, source := range []string{"smali/com/google/android/gms/internal/palevil/Client.smali", "smali/com/google/android/gms/ads/identifierevil/Client.smali", "smali/com/google/android/gms/app/Client.smali"} {
		if got := SDKServiceReferenceRole("www.google.com", source); got != "" {
			t.Errorf("unrelated source lost independent witness: %s %q", source, got)
		}
	}
	if got := SDKServiceReferenceRole("imasdk.googleapis.com", "smali/com/google/android/gms/ads/identifier/Client.smali"); got != "" {
		t.Errorf("advertising-ID exception expanded beyond its Google service: %q", got)
	}
	if got := SDKServiceReferenceRole("www.google.com", "smali/com/google/android/gms/ads/identifier/Client.smali"); got != "" {
		t.Errorf("advertising-ID exception expanded beyond pagead2 ping: %q", got)
	}
}
