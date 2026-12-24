package pipeline

import (
	"mega-analyzer/pkg/internal/types"
	"strings"
	"testing"
)

func TestAdRequestHasIdentifierBoundaries(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{{"com/google/rpc/BadRequest$1", false}, {"customeradrequest", false}, {"adrequest_extra", false}, {"Lads/AdRequest$Builder;", true}, {`const-string v0, "AdRequest"`, true}, {"BadRequest then AdRequest", true}} {
		if got := adRequestTokenIndex([]byte(strings.ToLower(tc.text))) >= 0; got != tc.want {
			t.Fatalf("%q match=%v", tc.text, got)
		}
	}
}

func TestUSSDForwardingRequiresLinkedActivationAndAPI(t *testing.T) {
	for _, tc := range []struct {
		code         string
		linked, want bool
	}{{"*21*", true, true}, {"*#21#", true, false}, {"##21#", true, false}, {"*21*", false, false}} {
		r := types.NewAnalysisResult("fixture")
		owner := "Lapp/Forwarder;"
		wrapper := "Lapp/App$$ExternalSyntheticApiModelOutline0;"
		r.Files["Forwarder.smali"] = &types.FileAnalysis{Path: "Forwarder.smali", IsAppCode: true, SmaliClass: &types.SmaliClass{Name: owner, Methods: []types.SmaliMethod{
			{Name: "code", ReturnType: "Ljava/lang/String;", StringConsts: []types.StringConstant{{Value: tc.code}}},
			{Name: "execute", ReturnType: "V", Invokes: []types.Invoke{{Class: owner, Method: "code", ReturnType: "Ljava/lang/String;"}}},
		}}}
		if tc.linked {
			r.Files["Forwarder.smali"].SmaliClass.Methods[1].Invokes = append(r.Files["Forwarder.smali"].SmaliClass.Methods[1].Invokes, types.Invoke{Class: wrapper, Method: "m", ReturnType: "V"})
		}
		r.Files["Wrapper.smali"] = &types.FileAnalysis{Path: "Wrapper.smali", IsAppCode: true, SmaliClass: &types.SmaliClass{Name: wrapper, Methods: []types.SmaliMethod{{Name: "m", ReturnType: "V", Invokes: []types.Invoke{{Class: "android.telephony.TelephonyManager", Method: "sendUssdRequest"}}}}}}
		ctx := newSourceRuleContext()
		appendUSSDForwardingFacts(ctx, r)
		if ctx.Facts[linkedUSSDForwardingFact] != tc.want {
			t.Fatalf("code=%s linked=%v facts=%+v", tc.code, tc.linked, ctx.Facts)
		}
	}
}

func TestGlobalRulesReceiveRecoveredManifestPermissionDeclarations(t *testing.T) {
	r := types.NewAnalysisResult(t.TempDir())
	path := "assets/payload (offline-recovered)!/AndroidManifest.xml"
	r.Files[path] = &types.FileAnalysis{Path: path, XMLData: &types.XMLAnalysis{ManifestSource: `<manifest xmlns:android="http://schemas.android.com/apk/res/android"><uses-permission android:name="android.permission.CALL_PHONE"/></manifest>`}}
	ctx := buildRuleContext(r)
	found := false
	for _, permission := range ctx.Permissions {
		found = found || permission == "android.permission.CALL_PHONE"
	}
	if !found {
		t.Fatal("global rule context lost recovered manifest permission")
	}
	if ctx.Sources["permission"]["android.permission.CALL_PHONE"].File != path {
		t.Fatal("permission attributed to wrong manifest")
	}
}
