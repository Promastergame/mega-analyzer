package networkrefs

import "testing"

func TestLicenseReferenceContext(t *testing.T) {
	for _, source := range []string{
		"res/raw/license.txt", "res/raw/license_lgpl.txt:4", `C:\scan\META-INF\LICENSE.txt`,
		"assets/inner.apk!/META-INF/NOTICE", "META-INF/LICENSE-2.0", "META-INF/NOTICE.md",
	} {
		if !IsLicenseDocumentPath(source) || !IsLicenseReference("http://legal-document.org/", source) {
			t.Errorf("legal document was treated as an endpoint source: %s", source)
		}
	}
	for _, source := range []string{
		"smali/app/LicenseManager.smali", "res/raw/license_config.json", "assets/notice.apk",
		"assets/license.so", "META-INF/license.dex",
	} {
		if IsLicenseDocumentPath(source) {
			t.Errorf("code/config was mistaken for legal text: %s", source)
		}
	}
	for _, value := range []string{"http://fsf.org/", "https://www.gnu.org/licenses/lgpl.html", "https://opensource.org/licenses/MIT", "www.gnu.org", "fsf.org:80"} {
		if !IsLicenseReference(value, "") {
			t.Errorf("license reference retained: %s", value)
		}
		if omit, _ := ReferenceContext(value, false); !omit {
			t.Errorf("license reference not excluded by shared context: %s", value)
		}
	}
	for _, value := range []string{
		"http://fsf.org.attacker.com/", "http://evilgnu.org/", "http://www.gnu.org@evil.com/",
		"http://controller.org/licenses/", "http://gnu.org:8080/control", "wss://gnu.org/control", "http://sub.gnu.org/control",
	} {
		if IsLicenseReference(value, "") {
			t.Errorf("non-license endpoint suppressed: %s", value)
		}
	}
}
