package trackers

import (
	"os"
	"testing"
)

func TestGeneratedSDKNamespacesInLocalSample(t *testing.T) {
	const sample = "../../../viruses/ecdd92123fbe0f566c88b94965e26203c9fd99ef62c9316beede94f212cd0c25.apk"
	if _, err := os.Stat(sample); err != nil {
		t.Skip("local APK fixture is unavailable")
	}
	report, err := Scan(sample)
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 0 || report.Score != 0 || report.Verdict != "unverified" || len(report.UnverifiedMatches) != 9 {
		t.Fatalf("generated namespaces scored as real SDKs: %+v", report)
	}
}
