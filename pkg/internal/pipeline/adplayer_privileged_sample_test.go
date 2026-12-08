package pipeline

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/apkloader/axml"
	"mega-analyzer/pkg/internal/finding"
)

// Exercise real DEX-generated instructions and the Handler.post callback in
// the service startup chain; synthetic direct-call fixtures do not cover it.
func TestLocalAdplayerPrivilegedOperationPaths(t *testing.T) {
	const sample = "../../../viruses/9fd5973d8c7d65f6bc65297138ce08905f4c2613319df48ccfca7c7c6d106a40.apk"
	if _, err := os.Stat(sample); os.IsNotExist(err) {
		t.Skip("local adplayer APK fixture unavailable")
	} else if err != nil {
		t.Fatal(err)
	}
	z, err := zip.OpenReader(sample)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	readEntry := func(entry *zip.File) []byte {
		t.Helper()
		reader, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		data, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var manifestSource string
	for _, entry := range z.File {
		if entry.Name != "AndroidManifest.xml" {
			continue
		}
		manifest, err := axml.Decode(readEntry(entry))
		if err != nil {
			t.Fatal(err)
		}
		manifestSource = string(manifest.XMLBytes)
		break
	}
	if manifestSource == "" {
		t.Fatal("sample has no decoded manifest source")
	}
	r := bankingRegressionResult(manifestSource)
	classes := map[string]bool{}
	for _, entry := range z.File {
		if !strings.HasSuffix(strings.ToLower(entry.Name), ".dex") {
			continue
		}
		parser, err := apkloader.ParseDEXLazy(context.Background(), readEntry(entry))
		if err != nil {
			t.Fatalf("parse %s: %v", entry.Name, err)
		}
		for _, class := range parser.GetClasses() {
			if !strings.HasPrefix(class.ClassName, "Lcom/cy/adplayer/") && !strings.HasPrefix(class.ClassName, "Lcom/media/systemadsolution/") {
				continue
			}
			classes[class.ClassName] = true
			path := "smali/" + strings.TrimSuffix(strings.TrimPrefix(class.ClassName, "L"), ";") + ".smali"
			bankingDispatchFixture(t, r, path, string(apkloader.GenerateSmaliClass(class, parser)))
		}
		parser.Close()
	}
	for _, name := range []string{
		"Lcom/cy/adplayer/services/AdServices;",
		"Lcom/cy/adplayer/services/AdServices$$ExternalSyntheticLambda6;",
		"Lcom/cy/adplayer/update/SilentUpdateManager;",
		"Lcom/cy/adplayer/update/SilentUpdateManager$RootSilentInstaller;",
		"Lcom/cy/adplayer/utils/SystemScreensaverConfigurator;",
		"Lcom/cy/adplayer/utils/AdvancedShellExecutor;",
	} {
		if !classes[name] {
			t.Fatalf("missing required sample class %s", name)
		}
	}
	items := privilegedOperationsByRule(r)
	for _, rule := range []string{
		"android.installation.privileged_silent_updater",
		"android.persistence.root_system_configuration",
		"android.evasion.hidden_launcher_sensitive_background",
		"android.interception.activity_controller",
		"android.execution.hidden_binder_shell",
		"android.installation.hidden_package_manager",
	} {
		item, ok := items[rule]
		if !ok || item.Severity != "high" || item.Kind != finding.KindMalware || len(item.Evidence) < 3 {
			t.Errorf("sample lacks high privileged capability %s: %+v", rule, item)
		}
	}
	worker := items["android.persistence.app_work_manager_worker"]
	if worker.Severity != "info" || worker.Kind != finding.KindInventory || !strings.Contains(worker.Evidence[0].Snippet, "BootStartupWorker") {
		t.Errorf("app-owned worker implementation missing or unscheduled worker promoted to persistence: %+v", worker)
	}
	foreground := items["android.observation.dumpsys_foreground_activity"]
	if foreground.Kind != finding.KindInventory || len(foreground.Evidence) < 2 {
		t.Errorf("dumpsys foreground observation not inventoried: %+v", foreground)
	}
	controller := items["android.interception.activity_controller"]
	if !strings.Contains(controller.Description, "replacement UI launches") {
		t.Errorf("activityStarting -> registered Handler callback -> startActivity path lost: %+v", controller)
	}
	profile := items["android.permissions.privileged_system_control"]
	if profile.Severity != "medium" || len(profile.Evidence) != 10 {
		t.Errorf("sample privileged permission profile incomplete: %+v", profile)
	}
	var startupEvidence, installerEvidence strings.Builder
	for _, evidence := range items["android.persistence.root_system_configuration"].Evidence {
		startupEvidence.WriteString(evidence.Snippet + " " + evidence.Location.Method + "\n")
	}
	for _, method := range []string{"onCreate", "applySystemScreensaverIfConfigured", "applyViaShell", "executeCommandAuto", "executeRootCommand"} {
		if !strings.Contains(startupEvidence.String(), method) {
			t.Errorf("sample startup path lost %s: %s", method, startupEvidence.String())
		}
	}
	for _, evidence := range items["android.installation.privileged_silent_updater"].Evidence {
		installerEvidence.WriteString(evidence.Snippet + "\n")
	}
	for _, marker := range []string{"createSession", "commit", "su", "INSTALL_PACKAGES", "DELETE_PACKAGES", "api.360mads.com/api/device/getUpdateConfig"} {
		if !strings.Contains(installerEvidence.String(), marker) {
			t.Errorf("sample installer evidence lost %s: %s", marker, installerEvidence.String())
		}
	}
	t.Logf("checked %d app classes; %d privileged-operation findings", len(classes), len(items))
}
