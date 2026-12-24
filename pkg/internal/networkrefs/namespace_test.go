package networkrefs

import (
	"reflect"
	"testing"
)

func TestXMLResourceNamesAndReferencesAreNotEndpointLiterals(t *testing.T) {
	content := []byte(`<resources><public type="string" name="https://www.india.gov.in/15/name" id="0x7f080001"/></resources>`)
	if got := LiteralURLs(string(content)); len(got) != 0 {
		t.Fatalf("resource name became URL evidence: %v", got)
	}

	manifest := []byte(`<manifest package="example.app"><application android:label="@https://www.india.gov.in/15/https://www.india.gov.in/" android:src="https://cdn.example.org/app/icon.png"/></manifest>`)
	if got, want := LiteralURLs(string(manifest)), []string{"https://cdn.example.org/app/icon.png"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("manifest resource reference or real URL classified incorrectly: got %v want %v", got, want)
	}
}

func TestXMLResourceNameURLNeedsResourceNameAttribute(t *testing.T) {
	content := `<resources><string name="server_url">https://controller.example/api</string><item type="drawable" name="https://www.india.gov.in/icon.png"/></resources>`
	if got, want := LiteralURLs(content), []string{"https://controller.example/api"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("resource name URL should be excluded without hiding a resource value URL: got %v want %v", got, want)
	}
}
