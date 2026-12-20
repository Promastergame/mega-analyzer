package report

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/networkrefs"
	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/types"
)

func TestNetworkInventorySurvivesSDKMatchSuppression(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Files["smali/com/unity3d/Config.smali"] = &types.FileAnalysis{
		SmaliClass: &types.SmaliClass{Methods: []types.SmaliMethod{{StringConsts: []types.StringConstant{{Value: "https://sdk.example.org/config?secret=omit", SourceLocation: types.SourceLocation{Line: 12}}}}}},
	}
	r.Files["smali/app/Loader.smali"] = &types.FileAnalysis{RecoveredStrings: []string{"https://decoded.example.es/api?token=omit", "controller.example.org", "http://www.jpg"}}
	items := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	if len(items) != 3 {
		t.Fatalf("literal inventory missing or polluted: %+v", items)
	}
	for _, item := range items {
		if strings.Contains(item.Value, "omit") {
			t.Fatal("URL query leaked")
		}
		if item.Value == "sdk.example.org" && (!strings.HasSuffix(item.File, ":12") || item.Recovered) {
			t.Fatalf("source lost: %+v", item)
		}
		if item.Value == "decoded.example.es" && !item.Recovered {
			t.Fatalf("plaintext provenance lost: %+v", item)
		}
	}
	intelligence := buildStaticIntelligence(r, items)
	if len(intelligence.IOCs) < 3 {
		t.Fatalf("literal hosts did not reach IOCs: %+v", intelligence.IOCs)
	}
}

func TestNetworkInventoryMetadataAddressesRetainsMixedTransportUse(t *testing.T) {
	const fixture = `.class public Lapp/Config;
.super Ljava/lang/Object;
.method public static a(Ljava/lang/String;)V
.registers 5
const-string v4, "7.3.0.5"
const-string v3, "@gw_adnetstatus@"
invoke-static {p0, v3, v4}, Lapp/Replace;->a(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
%s
return-void
.end method`
	for _, mixed := range []bool{false, true} {
		transport := ""
		if mixed {
			transport = "invoke-static {v4}, Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;"
		}
		class, err := parser.NewSmaliParser(strings.Replace(fixture, "%s", transport, 1)).Parse()
		if err != nil {
			t.Fatal(err)
		}
		refs := literalNetworkReferences(&types.FileAnalysis{Path: "smali/app/Config.smali", SmaliClass: class})
		if (len(refs) == 1 && refs[0].value == "7.3.0.5") != mixed || !mixed && len(refs) != 0 {
			t.Fatalf("mixed=%v: metadata/transport references=%+v", mixed, refs)
		}
		networkrefs.MarkSmaliMetadataAddresses(class)
		for i := range class.Methods {
			class.Methods[i].Body, class.Methods[i].Instructions = nil, nil
		}
		refs = literalNetworkReferences(&types.FileAnalysis{Path: "smali/app/Config.smali", SmaliClass: class})
		if (len(refs) == 1 && refs[0].value == "7.3.0.5") != mixed || !mixed && len(refs) != 0 {
			t.Fatalf("mixed=%v after slimming: metadata/transport references=%+v", mixed, refs)
		}
	}
}

func TestBrotliStringDictionaryIsNotLiteralNetworkInventory(t *testing.T) {
	file := &types.FileAnalysis{Path: "classes.dex!/smali/org/brotli/dec/Dictionary$DataHolder2.smali", RecoveredStrings: []string{"https://noise.example.es"},
		SmaliClass: &types.SmaliClass{Fields: []types.SmaliField{{Value: `"http://dictionary.example.br"`}}},
	}
	if len(literalNetworkReferences(file)) != 0 {
		t.Fatal("compression dictionary became network inventory")
	}
}

func TestVersionConstantsDoNotBecomeIPInventory(t *testing.T) {
	class, err := parser.NewSmaliParser(`.class public Lsdk/BuildConfig;
.super Ljava/lang/Object;
.field public static final VERSION_NAME:Ljava/lang/String; = "0.2.0.0"
.field public static final ADAPTER_VERSION:Ljava/lang/String; = "6.20.0.0"
.field public static final SERVER_IP:Ljava/lang/String; = "5.27.2.0"
.method public getAdapterVersion()Ljava/lang/String;
.registers 1
const-string v0, "7.3.0.5"
return-object v0
.end method`).Parse()
	if err != nil {
		t.Fatal(err)
	}
	file := &types.FileAnalysis{Path: "smali/sdk/BuildConfig.smali", SmaliClass: class}
	refs := literalNetworkReferences(file)
	if len(refs) != 1 || refs[0].value != "5.27.2.0" {
		t.Fatalf("version values became addresses or real endpoint was hidden: %+v", refs)
	}
}

func TestSmaliMetadataAddressDoesNotReenterIOCThroughNetworkReferences(t *testing.T) {
	const code = `.class public Lapp/Status;
.super Ljava/lang/Object;
.method public static a(Ljava/lang/String;)V
.registers 5
const-string v4, "0.6.0.0"
if-eqz p0, :replace
const-string v4, "0.2.0.0"
:replace
const-string v3, "@gw_adnetstatus@"
invoke-static {p0, v3, v4}, Lapp/Replace;->a(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
return-void
.end method`
	class, err := parser.NewSmaliParser(code).Parse()
	if err != nil {
		t.Fatal(err)
	}
	var references []types.NetworkReference
	for _, method := range class.Methods {
		for _, literal := range method.StringConsts {
			if literal.Value == "0.2.0.0" || literal.Value == "0.6.0.0" {
				references = append(references, types.NetworkReference{URL: literal.Value, Line: literal.Line, Source: "hardcoded-ip detector"})
			}
		}
	}
	file := &types.FileAnalysis{Path: "smali/app/Status.smali", SmaliClass: class, NetworkReferences: references}
	if got := literalNetworkReferences(file); len(got) != 0 {
		t.Fatalf("status versions re-entered the IOC inventory through detector references: %+v", got)
	}
	// This is the CLI's report path: instructions are released before the
	// renderers consume retained string constants and detector references.
	networkrefs.MarkSmaliMetadataAddresses(class)
	for i := range class.Methods {
		class.Methods[i].Body, class.Methods[i].Instructions = nil, nil
	}
	if got := literalNetworkReferences(file); len(got) != 0 {
		t.Fatalf("status versions re-entered the IOC inventory after body slimming: %+v", got)
	}
}

func TestVersionNamedMethodWithAddressUseIsRetained(t *testing.T) {
	class, err := parser.NewSmaliParser(`.class public Lapp/Net;
.super Ljava/lang/Object;
.field public static final SDK_VERSION:Ljava/lang/String; = "6.20.0.0"
.method public getVersionName()Ljava/lang/String;
.registers 1
const-string v0, "7.3.0.5"
invoke-static {v0}, Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;
return-object v0
.end method
.method public connect()V
.registers 1
sget-object v0, Lapp/Net;->SDK_VERSION:Ljava/lang/String;
invoke-static {v0}, Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;
return-void
.end method`).Parse()
	if err != nil {
		t.Fatal(err)
	}
	refs := literalNetworkReferences(&types.FileAnalysis{Path: "smali/app/Net.smali", SmaliClass: class})
	if len(refs) != 2 || refs[0].value != "7.3.0.5" || refs[1].value != "6.20.0.0" {
		t.Fatalf("version-named endpoints were hidden: %+v", refs)
	}
}

func TestBrotliDictionaryMatchesAreNotNetworkInventory(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Files["smali/org/brotli/dec/Dictionary$DataHolder2.smali"] = &types.FileAnalysis{
		Path:    "smali/org/brotli/dec/Dictionary$DataHolder2.smali",
		Matches: []types.Match{{Categorized: types.Categorized{Category: types.CategoryNetworkEndpoint}, Pattern: "http://www.example.click/path", Text: "http://www.example.click/path"}},
	}
	if got := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators(); len(got) != 0 {
		t.Fatalf("compression dictionary match became network inventory: %+v", got)
	}
}

func TestDecodedEndpointCandidateReachesIOCWithoutInventingSelectedURL(t *testing.T) {
	r := types.NewAnalysisResult("sample.apk")
	r.Files["app/Config.smali"] = &types.FileAnalysis{RecoveredArtifacts: []types.RecoveredArtifact{
		{Kind: "endpoint_config_candidate", Preview: "controller.example.es:8443", SourceLine: 15},
		{Kind: "endpoint_url_template", Preview: "https://{pool_entry}/api", SourceLine: 20},
	}}
	hosts := NewViewBuilder(r, DefaultOptions()).buildNetworkIndicators()
	intelligence := buildStaticIntelligence(r, hosts)
	if len(intelligence.IOCs) != 1 || intelligence.IOCs[0].Value != "controller.example.es" {
		t.Fatalf("concrete decoded candidate was lost or unresolved template became an IOC: %+v", intelligence.IOCs)
	}
}
