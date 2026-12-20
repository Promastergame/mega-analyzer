package manifestaudit

import (
	"testing"

	"mega-analyzer/pkg/internal/apkloader/axml"
)

func TestAssetPackExtractionServiceIsInfoNotMedium(t *testing.T) {
	exported := true
	m := &axml.Manifest{TargetSDK: 34, Services: []axml.Component{
		{Name: "com.google.android.play.core.assetpacks.AssetPackExtractionService", Exported: &exported},
		{Name: "com.example.app.CustomService", Exported: &exported},
	}}
	r := Audit("a.apk", m)
	if issue := hasIssue(r, "service_exported_no_permission"); issue == nil || issue.Component != "com.example.app.CustomService" {
		t.Fatalf("custom exported service must stay MEDIUM/no-permission: %+v", issue)
	}
	info := hasIssue(r, "service_exported_sdk_service")
	if info == nil {
		t.Fatal("Play Core AssetPackExtractionService must be recorded as SDK info inventory")
	}
	if info.Severity != SevInfo || info.Score != 0 {
		t.Fatalf("SDK service must be info/score 0, got %s/%d", info.Severity, info.Score)
	}
	for _, issue := range r.Issues {
		if issue.ID == "service_exported_no_permission" && issue.Component == "com.google.android.play.core.assetpacks.AssetPackExtractionService" {
			t.Fatalf("SDK service still flagged as vulnerable: %+v", issue)
		}
	}
}
