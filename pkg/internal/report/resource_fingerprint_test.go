package report

import (
	"encoding/json"
	"mega-analyzer/pkg/internal/testutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestResourceBuilderFingerprintSurvivesIdentityAndCountRotation(t *testing.T) {
	r := types.NewAnalysisResult("")
	r.AppPackage = "first.package"
	r.Run = &types.RunMetadata{ArtifactSHA256: strings.Repeat("a", 64), APKSigning: &types.APKSigningInfo{Certificates: []types.APKCertificate{{SHA256: strings.Repeat("b", 64)}}}}
	r.ResourceProfile = &types.AndroidResourceProfile{GeneratedAttributes: 80, GeneratedRawResources: 5, SyncAdapter: true, Authenticator: true}
	a := buildCampaignFingerprint(r)
	r.AppPackage = "rotated.package"
	r.Run.ArtifactSHA256 = strings.Repeat("c", 64)
	r.Run.APKSigning.Certificates[0].SHA256 = strings.Repeat("d", 64)
	r.ResourceProfile.GeneratedAttributes = 92
	r.ResourceProfile.GeneratedRawResources = 7
	b := buildCampaignFingerprint(r)
	if a.ResourceBuilderSHA256 == "" || a.ResourceBuilderSHA256 != b.ResourceBuilderSHA256 || a.SHA256 == b.SHA256 {
		t.Fatalf("resource similarity lost or certificate identity conflated: %+v %+v", a, b)
	}
	base := testutil.TempDir(t)
	oldDir, newDir := filepath.Join(base, "old"), filepath.Join(base, "new")
	for _, dir := range []string{oldDir, newDir} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := json.Marshal(a)
	if err := os.WriteFile(filepath.Join(oldDir, "FINGERPRINT.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	compareFingerprint(&b, newDir)
	if len(b.Matches) != 1 || !strings.Contains(b.Matches[0], "Matching resource builder profile") {
		t.Fatalf("cross-certificate resource profile not compared: %+v", b.Matches)
	}
	r.ResourceProfile.GeneratedAttributes = 2
	if c := buildCampaignFingerprint(r); c.ResourceBuilderSHA256 != "" {
		t.Fatalf("ordinary sync/account XML produced a builder identity: %+v", c)
	}
}
