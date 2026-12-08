package main

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
	"mega-analyzer/pkg/internal/filter"
	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/report"
	"mega-analyzer/pkg/internal/types"
)

func TestReleaseMethodBodiesPreservesIMAServiceOwnership(t *testing.T) {
	hosts := []string{"admob-gmats.uc.r.appspot.com", "googleads.g.doubleclick.net", "imasdk.googleapis.com", "pagead2.googlesyndication.com", "www.google.com"}
	for _, prefix := range []string{"smali/", "F:/temporary/decoded-apk/smali/", `C:\temporary\decoded-apk\smali\`} {
		t.Run(prefix, func(t *testing.T) {
			result := types.NewAnalysisResult("F:/temporary/decoded-apk")
			path := prefix + "com/google/ads/interactivemedia/v3/internal/zzlv.smali"
			file := &types.FileAnalysis{Path: path, IsLibrary: true, SmaliClass: &types.SmaliClass{Name: "Lcom/google/ads/interactivemedia/v3/internal/zzlv;", Methods: []types.SmaliMethod{{Name: "setup"}}}}
			for _, host := range hosts {
				value := "https://" + host + "/sdk"
				file.SmaliClass.Methods[0].StringConsts = append(file.SmaliClass.Methods[0].StringConsts, types.StringConstant{Value: value})
				file.NetworkReferences = append(file.NetworkReferences, types.NetworkReference{URL: value, Line: 21, Role: "Network endpoint", RoleEvidence: []string{path + " · SDK request API"}})
			}
			result.Files[path] = file
			releaseMethodBodies(result, nil)
			view := report.NewViewBuilder(result, report.DefaultOptions()).Build()
			if len(view.Intelligence.IOCs) != 0 || len(view.Intelligence.References) != 5 {
				t.Fatalf("SDK ownership lost after CLI slim/report preparation: %+v", view.Intelligence)
			}
			appPath := prefix + "app/Client.smali"
			app := &types.FileAnalysis{Path: appPath, IsAppCode: true, SmaliClass: &types.SmaliClass{Name: "Lapp/Client;"}}
			for _, host := range hosts {
				app.NetworkReferences = append(app.NetworkReferences, types.NetworkReference{URL: "https://" + host + "/app-endpoint"})
			}
			result.Files[appPath] = app
			releaseMethodBodies(result, nil)
			view = report.NewViewBuilder(result, report.DefaultOptions()).Build()
			if len(view.Intelligence.IOCs) != 5 || len(view.Intelligence.References) != 0 {
				t.Fatalf("SDK ownership hid independent app endpoints after CLI preparation: %+v", view.Intelligence)
			}
		})
	}
}

func TestLocalAdplayerIMAServiceContextSurvivesReportPreparation(t *testing.T) {
	const sample = "../../../viruses/9fd5973d8c7d65f6bc65297138ce08905f4c2613319df48ccfca7c7c6d106a40.apk"
	archive, err := zip.OpenReader(sample)
	if os.IsNotExist(err) {
		t.Skip("local adplayer APK fixture unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	hosts := []string{"admob-gmats.uc.r.appspot.com", "googleads.g.doubleclick.net", "imasdk.googleapis.com", "pagead2.googlesyndication.com", "www.google.com"}
	result := types.NewAnalysisResult(sample)
	ownership := filter.NewFilter()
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
		dex, err := apkloader.ParseDEXLazy(context.Background(), data)
		if err != nil {
			t.Fatal(err)
		}
		for _, class := range dex.GetClasses() {
			content := string(apkloader.GenerateSmaliClass(class, dex))
			containsHost := false
			for _, host := range hosts {
				containsHost = containsHost || strings.Contains(content, host)
			}
			if !containsHost {
				continue
			}
			path := "smali/" + strings.TrimSuffix(strings.TrimPrefix(class.ClassName, "L"), ";") + ".smali"
			parsed, err := parser.NewSmaliParser(content).Parse()
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(content, "\n")
			for index := range parsed.Methods {
				method := &parsed.Methods[index]
				if method.LineStart > 0 && method.LineEnd <= len(lines) {
					method.Body = lines[method.LineStart-1 : method.LineEnd]
				}
			}
			classification := ownership.ClassifyForPipeline(path)
			result.Files[path] = &types.FileAnalysis{Path: path, SmaliClass: parsed, IsLibrary: classification.IsLibrary, IsAppCode: !classification.IsLibrary}
			for _, host := range hosts {
				if strings.Contains(content, host) {
					t.Logf("service source %s lib=%v host=%s", path, classification.IsLibrary, host)
				}
			}
		}
		dex.Close()
	}
	releaseMethodBodies(result, nil)
	view := report.NewViewBuilder(result, report.DefaultOptions()).Build()
	for _, host := range hosts {
		retained := false
		for _, ref := range view.Intelligence.References {
			retained = retained || ref.Value == host
		}
		if !retained {
			t.Errorf("IMA service lost contextual inventory: %s", host)
		}
		for _, ioc := range view.Intelligence.IOCs {
			if ioc.Value == host {
				t.Errorf("IMA service leaked into IOC after report preparation: %+v", ioc)
			}
		}
	}
	t.Logf("%d classes, %d context references", len(result.Files), len(view.Intelligence.References))
}
