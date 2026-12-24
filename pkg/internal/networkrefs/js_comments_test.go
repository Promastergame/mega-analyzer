package networkrefs

import (
	"reflect"
	"strings"
	"testing"
)

func TestJSCommentRangesRespectStringsRegexAndTemplates(t *testing.T) {
	content := []byte("var api = \"https://api.example.net/v1\"; // docs https://comment.example.net/x\n" +
		"/* block http://old.example.net/y */ var r = /https?:\\/\\/re.example.net/;\n" +
		"var tpl = `text // not a comment ${1 + 2} http://tpl.example.net/`;\n" +
		"var c = a / b / 2; // trailing http://tail.example.net/\n")
	ranges := JSCommentRanges(content)
	for _, probe := range []string{
		"https://api.example.net/v1", // string literal: not a comment
		"re.example.net",             // regex literal: not a comment
		"tpl.example.net",            // template text: not a comment
	} {
		idx := strings.Index(string(content), probe)
		if idx < 0 || IsJSCommentOffset(ranges, idx) {
			t.Errorf("%s (idx=%d) misclassified as comment", probe, idx)
		}
	}
	for _, probe := range []string{"comment.example.net", "old.example.net", "tail.example.net"} {
		idx := strings.Index(string(content), probe)
		if idx < 0 || !IsJSCommentOffset(ranges, idx) {
			t.Errorf("%s (idx=%d) not detected as comment", probe, idx)
		}
	}
	stripped := string(StripJSComments(content))
	if !strings.Contains(stripped, "https://api.example.net/v1") {
		t.Error("stripper ate a string-literal URL")
	}
	if strings.Contains(stripped, "comment.example.net") || strings.Contains(stripped, "old.example.net") {
		t.Error("stripper left comment URLs behind")
	}
}

func TestLiteralURLsTrimFullwidthPunctAndPlaceholderRole(t *testing.T) {
	got := LiteralURLs("see http://newrpg.seesaa.net/） and https://www.pixijs.com/ for details")
	want := []string{"http://newrpg.seesaa.net/", "https://www.pixijs.com/"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LiteralURLs = %v, want %v", got, want)
	}
	for _, host := range []string{"www.example.com", "example.com", "foo.com", "www.mydomain.com"} {
		if role := ReferenceOnlyNetworkRole("https://" + host + "/"); role != PlaceholderReferenceRole {
			t.Errorf("%s role = %q, want placeholder", host, role)
		}
		if !IsPlaceholderHost(host) {
			t.Errorf("%s should be a placeholder host", host)
		}
	}
	if IsPlaceholderHost("api.example.com") {
		t.Error("subdomain of a placeholder domain must keep endpoint classification")
	}
	if role := ReferenceOnlyNetworkRole("https://api.example.com/v1"); role == PlaceholderReferenceRole {
		t.Error("api.example.com must not be treated as a bare placeholder host")
	}
	// PixiJS's console banner URL is library branding, not an endpoint.
	if role := ReferenceOnlyNetworkRole("http://www.pixijs.com/"); role != SDKDocumentationReferenceRole {
		t.Errorf("pixijs banner role = %q, want SDK documentation reference", role)
	}
	if role := ReferenceOnlyNetworkRole("https://www.pixijs.com/api/upload?token=x"); role == SDKDocumentationReferenceRole {
		t.Error("decorated pixijs URL must keep independent endpoint evidence")
	}
	if len(LiteralURLs("http://a and http://... done")) != 0 {
		t.Errorf("dotless residues accepted as URLs: %v", LiteralURLs("http://a and http://... done"))
	}
}
