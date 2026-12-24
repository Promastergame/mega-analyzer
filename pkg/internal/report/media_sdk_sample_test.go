package report

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/types"
)

func TestLocalMediaSDKNetworkInventory(t *testing.T) {
	const sample = "../../../viruses/9fd5973d8c7d65f6bc65297138ce08905f4c2613319df48ccfca7c7c6d106a40.apk"
	if _, err := os.Stat(sample); err != nil {
		t.Skip("local APK fixture unavailable")
	}
	archive, err := zip.OpenReader(sample)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	wanted := map[string]bool{}
	for _, class := range []string{
		"androidx/media3/extractor/metadata/emsg/EventMessage", "com/thoughtworks/xstream/io/xml/Dom4JDriver",
		"com/thoughtworks/xstream/io/xml/SaxWriter", "com/google/android/exoplayer2/source/dash/DashMediaPeriod",
		"com/google/android/exoplayer2/source/dash/manifest/DashManifestParser", "androidx/media3/exoplayer/drm/FrameworkMediaDrm",
		"androidx/media3/datasource/RawResourceDataSource", "com/google/ads/interactivemedia/v3/internal/zzaap",
		"com/sensorsdata/analytics/android/sdk/SensorsDataAPI$34", "com/sensorsdata/analytics/android/sdk/visual/utils/AlertMessageUtils",
		"androidx/media3/extractor/jpeg/JpegMotionPhotoExtractor", "com/thoughtworks/xstream/persistence/FilePersistenceStrategy",
		"androidx/media3/exoplayer/drm/HttpMediaDrmCallback", "com/google/ads/interactivemedia/v3/impl/zzdo",
		"androidx/browser/browseractions/BrowserActionsIntent", "androidx/media3/extractor/text/ttml/TtmlParser", "io/github/xstream/mxparser/MXParser",
		"com/google/ads/interactivemedia/v3/internal/zzlv", "com/google/ads/interactivemedia/v3/impl/zzbs", "com/google/ads/interactivemedia/pal/zzs",
	} {
		wanted["L"+class+";"] = true
	}
	r := types.NewAnalysisResult(sample)
	quoted := regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	checked := 0
	for _, entry := range archive.File {
		if !strings.HasSuffix(entry.Name, ".dex") {
			continue
		}
		reader, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := apkloader.ParseDEXLazy(context.Background(), data)
		if err != nil {
			t.Fatal(err)
		}
		for _, class := range parsed.GetClasses() {
			if !wanted[class.ClassName] {
				continue
			}
			checked++
			path := entry.Name + "!/smali/" + strings.TrimSuffix(strings.TrimPrefix(class.ClassName, "L"), ";") + ".smali"
			file := &types.FileAnalysis{Path: path, SmaliClass: &types.SmaliClass{Methods: []types.SmaliMethod{{}}}}
			for _, literal := range quoted.FindAllString(string(apkloader.GenerateSmaliClass(class, parsed)), -1) {
				value, err := strconv.Unquote(literal)
				if err != nil {
					continue
				}
				file.SmaliClass.Methods[0].StringConsts = append(file.SmaliClass.Methods[0].StringConsts, types.StringConstant{Value: value})
				if value == "null@null.xml" {
					file.Matches = append(file.Matches, types.Match{Categorized: types.Categorized{Category: types.CategoryEmailAddress}, Pattern: value})
				}
			}
			r.Files[path] = file
		}
		parsed.Close()
	}
	if checked != len(wanted) {
		t.Fatalf("checked %d of %d fixture classes", checked, len(wanted))
	}
	noise := map[string]bool{}
	for _, value := range []string{"aomedia.org", "apache.org", "com.thoughtworks.xstream", "dashif.org", "default.url", "developer.android.com", "developer.apple.com", "en.wikipedia.org", "g.co", "github.com", "manual.sensorsdata.cn", "ns.adobe.com", "schemas.microsoft.com", "www.dom.com", "www.example.com", "www.w3.org", "xml.org", "xmlpull.org", "null@null.xml"} {
		noise[value] = true
	}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	services := map[string]bool{}
	for _, host := range []string{"admob-gmats.uc.r.appspot.com", "googleads.g.doubleclick.net", "imasdk.googleapis.com", "pagead2.googlesyndication.com", "www.google.com"} {
		services[host] = false
	}
	for _, item := range items {
		if noise[item.Value] {
			t.Errorf("fixture SDK metadata leaked: %+v", item)
		}
		if _, service := services[item.Value]; service {
			services[item.Value] = true
			if item.Role != networkrefs.IMAServiceReferenceRole || len(item.RoleEvidence) == 0 {
				t.Errorf("fixture IMA service lost contextual role/evidence: %+v", item)
			}
		}
	}
	intel := buildStaticIntelligence(r, items)
	for host, retained := range services {
		if !retained {
			t.Errorf("fixture IMA service missing from network inventory: %s", host)
		}
		if hasIOC(intel.IOCs, "domain", host) {
			t.Errorf("fixture IMA service misclassified as operational IOC: %s", host)
		}
		if !hasIOC(intel.References, "domain", host) {
			t.Errorf("fixture IMA service missing from context references: %s", host)
		}
	}
}
