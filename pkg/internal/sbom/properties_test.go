package sbom

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAPKSDKPropertiesAndVersionMarkers(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"firebase-analytics.properties":                                        "# Library properties\nversion=22.1.2\nclient=firebase-analytics\nfirebase-analytics_client=22.1.2\n",
		"play-services-basement.properties":                                    "version : 18.5.0\nclient play-services-basement\n",
		"firebase-crashlytics.properties":                                      "client=firebase-crashlytics\nfirebase-crashlytics_client=19.4.0\n",
		"META-INF/androidx.core_core.version":                                  "1.15.0\n",
		"META-INF/com.google.firebase_firebase-analytics.version":              "22.1.2\n",
		"META-INF/maven/com.google.firebase/firebase-analytics/pom.properties": "groupId=com.google.firebase\nartifactId=firebase-analytics\nversion=22.1.2\n",
		"META-INF/com.google.firebase_firebase-analytics-ktx.version":          "22.1.2\n",
		"app.properties":                           "version=99\nname=some-app\n",
		"assets/firebase-config.properties":        "version=99\nclient=firebase-config\n",
		"play-services-missing-version.properties": "client=play-services-missing-version\n",
	}
	for name, data := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := Extract(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r.Count != 5 || r.Score != 0 || !r.Incomplete || r.RejectedMetadata != 1 {
		t.Fatalf("unexpected inventory: %+v", r)
	}
	want := map[string]string{
		"firebase-analytics":     "pkg:maven/com.google.firebase/firebase-analytics@22.1.2",
		"firebase-analytics-ktx": "pkg:maven/com.google.firebase/firebase-analytics-ktx@22.1.2",
		"firebase-crashlytics":   "pkg:maven/com.google.firebase/firebase-crashlytics@19.4.0",
		"play-services-basement": "pkg:maven/com.google.android.gms/play-services-basement@18.5.0",
		"core":                   "pkg:maven/androidx.core/core@1.15.0",
	}
	for _, dep := range r.Deps {
		if dep.PURL != want[dep.Name] {
			t.Errorf("wrong component coordinate: %+v", dep)
		}
		if dep.Name == "firebase-analytics" && len(dep.Evidence) != 3 {
			t.Errorf("duplicate components did not retain all evidence: %+v", dep)
		}
		delete(want, dep.Name)
	}
	if len(want) != 0 {
		t.Fatalf("missing dependencies: %v", want)
	}
}

func TestPropertiesRequireDependencyIdentityAndVersion(t *testing.T) {
	for _, tc := range []struct{ name, text string }{
		{"application.properties", "version=1.0"},
		{"firebase-analytics.properties", "client=ordinary-app\nversion=1.0"},
		{"firebase-analytics.properties", "version="},
		{"firebase-analytics.properties", "client=firebase-../../secret\nversion=1.0"},
		{"firebase-analytics.properties", "version=not-a-version"},
		{"firebase-analytics.properties", "version=1.0 malformed metadata"},
		{"firebase-analytics.properties", "version=1.0\x00payload"},
	} {
		if dep, ok := dependencyProperties(tc.name, tc.text); ok {
			t.Errorf("application config became dependency: %+v", dep)
		}
	}
}

func TestSDKDifferentVersionsRemainDistinct(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "META-INF"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "firebase-analytics.properties"), []byte("client=firebase-analytics\nversion=22.1.2"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "META-INF", "com.google.firebase_firebase-analytics.version"), []byte("21.0.0"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := Extract(dir)
	if err != nil || r.Count != 2 || r.Deps[0].Version == r.Deps[1].Version {
		t.Fatalf("distinct SDK versions were collapsed: %+v, %v", r, err)
	}
}
