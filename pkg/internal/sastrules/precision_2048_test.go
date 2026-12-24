package sastrules

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
)

func TestIntegrityVerifierReferencesDoNotProveTampering(t *testing.T) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	code := `.class public Lx1/l;
.super Ljava/lang/Object;
.method public static verifySignature(Z)Z
    .locals 1
    const-string v0, "GoogleSignatureVerifier"
    const-string v0, "com.google.android.gms"
    if-eqz p0, :invalid
    const/4 v0, 0x1
    return v0
    :invalid
    const/4 v0, 0x0
    return v0
.end method
.method public static other()Z
    .locals 1
    const/4 v0, 0x1
    return v0
.end method
`
	data, _, err := apkloader.AssembleSmaliText("Verifier.smali", code, 0)
	if err != nil {
		t.Fatal(err)
	}
	matches, _, _, err := engine.scanInput("classes.dex", data, nil)
	if err != nil {
		t.Fatal(err)
	}
	rep := newReport("test")
	rep.Matches = matches
	finalize(rep)
	for _, match := range rep.Matches {
		if match.RuleID == integrityVerifierRuleID {
			t.Fatalf("ordinary verification became tampering: %+v", match)
		}
	}
	for _, match := range rep.Observations {
		if match.RuleID == integrityVerifierRuleID && match.Severity == SevInfo &&
			strings.Contains(match.File, "classes.dex!/smali/x1/l.smali") && strings.Contains(match.ObservationReason, "Google Play Services") {
			return
		}
	}
	t.Fatalf("verifier reference missing from observations: %+v", rep.Observations)
}

func TestIntegrityVerifierRequiresCompleteUnconditionalStub(t *testing.T) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label, member string
		want          bool
	}{
		{"constant success", "verifySignature()Z\n.locals 1\nconst/4 v0, 0x1\nreturn v0\n.end method", true},
		{"empty validator", "enforceIntegrity()V\n.locals 0\nreturn-void\n.end method", true},
		{"constant failure", "verifySignature()Z\n.locals 1\nconst/4 v0, 0x0\nreturn v0\n.end method", false},
		{"different register", "verifySignature(Z)Z\n.locals 1\nconst/4 v0, 1\nreturn p0\n.end method", false},
		{"incomplete", "verifySignature()Z\n.locals 1\nconst/4 v0, 1\nreturn v0", false},
		{"ordinary callback", "onCreate()V\n.locals 0\nreturn-void\n.end method", false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			code := ".class public Lexample/Verifier;\n.super Ljava/lang/Object;\n# GoogleSignatureVerifier\n.method public static " + tc.member + "\n"
			matches := engine.scanFile("smali/example/Verifier.smali", []byte(code))
			for _, hit := range matches {
				if hit.RuleID == integrityVerifierRuleID {
					if (hit.Severity == SevHigh) != tc.want || (tc.want && hit.Line != 6) {
						t.Fatalf("unexpected severity or evidence location: %+v", hit)
					}
					return
				}
			}
			t.Fatalf("no verifier hit: %+v", matches)
		})
	}
}

func TestIntegrityVerifierBodyCanBeFoundWithoutAPIMarker(t *testing.T) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	code := `.class public Lexample/Verifier;
.super Ljava/lang/Object;
.method validateSignature()V
    .locals 0
    return-void
.end method
`
	for _, match := range engine.scanFile("smali/example/Verifier.smali", []byte(code)) {
		if match.RuleID == integrityVerifierRuleID && match.Severity == SevHigh && match.ObservationReason == "" {
			return
		}
	}
	t.Fatal("a no-op named verifier did not match without a separate API reference")
}

func TestGoogleLiteralsStayInEvidenceAndOutOfTitles(t *testing.T) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	key := "AIza" + strings.Repeat("M", 35)
	firebase := "https://project-example.firebaseio.com"
	for _, tc := range []struct{ rule, file, source, title, value string }{
		{googleAPIKeyRuleID, "res/values/strings.xml", `<string name="google_api_key">` + key + `</string><string name="next">other</string>`, "Google API key embedded", "AIzaMMMM…"},
		{firebaseURLRuleID, "res/values/strings.xml", `<string name="firebase_database_url">` + firebase + `</string><string name="next">other</string>`, "Firebase Realtime Database URL exposed", firebase},
		{firebaseURLRuleID, "smali/App.smali", `const-string v0, "` + firebase + `"`, "Firebase Realtime Database URL exposed", firebase},
	} {
		matches := engine.scanFile(tc.file, []byte("\n"+tc.source+"\nNEXT_LINE"))
		out := SummarizeFindings(&Report{Matches: matches})
		found := false
		for _, e := range out {
			if e.Reason != "["+tc.rule+"] "+tc.title {
				continue
			}
			found = true
			if e.Title != tc.title || e.Line != 2 || e.MatchedValue != tc.value ||
				!strings.Contains(e.SourceSnippet, tc.value) || strings.Contains(e.SourceSnippet, "NEXT_LINE") || strings.Contains(e.SourceSnippet, key) {
				t.Fatalf("unexpected literal evidence: %+v", e)
			}
		}
		if !found {
			t.Fatalf("%s missing: %+v", tc.rule, out)
		}
	}
	for _, match := range engine.scanFile("smali/App.smali", []byte(`const-string v0, "`+firebase+`.example"`)) {
		if match.RuleID == firebaseURLRuleID {
			t.Fatalf("Firebase domain suffix matched a different host: %+v", match)
		}
	}
}
