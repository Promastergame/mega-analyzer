package pipeline

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/parser"
	"mega-analyzer/pkg/internal/types"
)

func TestNearbyPortForIPRecoversSmaliHexPort(t *testing.T) {
	content := []byte(`const-string v0, "77.105.161.187"
const/16 v1, 0x1012
invoke-direct {v0, v1}, Ljava/net/Socket;-><init>(Ljava/lang/String;I)V`)
	start := bytes.Index(content, []byte("77.105.161.187"))
	if start < 0 {
		t.Fatal("fixture address missing")
	}
	if got := nearbyPortForIP(content, start, start+len("77.105.161.187")); got != "4114" {
		t.Fatalf("nearbyPortForIP = %q, want 4114", got)
	}
}

func TestIPv4MetadataAddressesRetainsMixedTransportUse(t *testing.T) {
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
		content := []byte(strings.Replace(fixture, "%s", transport, 1))
		class, err := parser.NewSmaliParser(string(content)).Parse()
		if err != nil {
			t.Fatal(err)
		}
		ctx := &FileDetectContext{Content: content, ContentLower: bytes.ToLower(content), Path: "smali/app/Config.smali", LineOffsets: types.NewLineOffsets(content), Class: class}
		analysis := &types.FileAnalysis{Path: ctx.Path, SmaliClass: class}
		NewThreatIndicatorsDetector().detectIPv4(ctx, NewFileSignals(ctx.Path), analysis)
		if (len(analysis.Matches) == 1 && analysis.Matches[0].Text == "7.3.0.5") != mixed || !mixed && len(analysis.Matches) != 0 {
			t.Fatalf("mixed=%v: metadata/transport references=%+v", mixed, analysis.Matches)
		}
	}
}

func TestIPv4FindingRetainsNearbyPort(t *testing.T) {
	content := []byte(`const-string v0, "77.105.161.187"
const/16 v1, 0x1012
invoke-direct {v0, v1}, Ljava/net/Socket;-><init>(Ljava/lang/String;I)V`)
	ctx := &FileDetectContext{
		Ctx:          context.Background(),
		Content:      content,
		ContentLower: bytes.ToLower(content),
		Path:         "smali/Support$SocketInfo.smali",
		LineOffsets:  types.NewLineOffsets(content),
	}
	analysis := &types.FileAnalysis{Path: ctx.Path}
	NewThreatIndicatorsDetector().detectIPv4(ctx, NewFileSignals(ctx.Path), analysis)
	for _, match := range analysis.Matches {
		if match.Category == types.CategoryHardcodedIP && match.Pattern == "77.105.161.187" {
			if got := match.Metadata["port"]; got != "4114" {
				t.Fatalf("IP metadata port = %q, want 4114", got)
			}
			if !bytes.Contains([]byte(match.Context), []byte("4114")) {
				t.Fatalf("IP context omitted port: %q", match.Context)
			}
			return
		}
	}
	t.Fatal("hardcoded IP match not found")
}

func TestIPv4DetectorSkipsBuildConfigVersionFieldsOnly(t *testing.T) {
	for _, version := range []string{"0.2.0.0", "5.27.2.0", "6.20.0.0", "7.3.0.5"} {
		content := []byte(".field public static final VERSION_NAME:Ljava/lang/String; = \"" + version + "\"\n")
		ctx := &FileDetectContext{Content: content, ContentLower: bytes.ToLower(content), Path: "smali/com/sdk/BuildConfig.smali", LineOffsets: types.NewLineOffsets(content)}
		analysis := &types.FileAnalysis{Path: ctx.Path}
		NewThreatIndicatorsDetector().detectIPv4(ctx, NewFileSignals(ctx.Path), analysis)
		if len(analysis.Matches) != 0 {
			t.Errorf("version field %s was emitted as an IP: %+v", version, analysis.Matches)
		}
	}

	content := []byte("const-string v0, \"5.27.2.0\"\n")
	ctx := &FileDetectContext{Content: content, ContentLower: bytes.ToLower(content), Path: "smali/com/app/Network.smali", LineOffsets: types.NewLineOffsets(content)}
	analysis := &types.FileAnalysis{Path: ctx.Path}
	NewThreatIndicatorsDetector().detectIPv4(ctx, NewFileSignals(ctx.Path), analysis)
	if len(analysis.Matches) != 1 || analysis.Matches[0].Text != "5.27.2.0" {
		t.Fatalf("ordinary numeric address was suppressed: %+v", analysis.Matches)
	}
}

func TestIPv4VersionContextPreservesBuildConfigServerAddresses(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		wantMatches int
	}{
		{"SDK_VERSION", "6.20.0.0", 0},
		{"ADAPTER_VERSION", "6.20.0.0", 0},
		{"SERVER_IP", "5.27.2.0", 1},
		{"versionNameServer", "5.27.2.0", 1},
	} {
		content := []byte(".field public static final " + tc.name + ":Ljava/lang/String; = \"" + tc.value + "\"\n")
		ctx := &FileDetectContext{Content: content, ContentLower: bytes.ToLower(content), Path: "smali/sdk/BuildConfig.smali", LineOffsets: types.NewLineOffsets(content)}
		analysis := &types.FileAnalysis{Path: ctx.Path}
		NewThreatIndicatorsDetector().detectIPv4(ctx, NewFileSignals(ctx.Path), analysis)
		if len(analysis.Matches) != tc.wantMatches {
			t.Errorf("%s: got %d matches, want %d", tc.name, len(analysis.Matches), tc.wantMatches)
		}
	}
}

func TestIPv4DetectorSkipsParsedVersionGetterOnly(t *testing.T) {
	content := []byte(`.class public Lsdk/Config;
.super Ljava/lang/Object;
.method public getAdapterVersion()Ljava/lang/String;
.registers 1
const-string v0, "7.3.0.5"
return-object v0
.end method
.method public connect()V
.registers 1
const-string v0, "77.105.161.187"
return-void
.end method`)
	class, err := parser.NewSmaliParser(string(content)).Parse()
	if err != nil {
		t.Fatal(err)
	}
	ctx := &FileDetectContext{Content: content, ContentLower: bytes.ToLower(content), Path: "smali/sdk/Config.smali", LineOffsets: types.NewLineOffsets(content), Class: class}
	analysis := &types.FileAnalysis{Path: ctx.Path, SmaliClass: class}
	NewThreatIndicatorsDetector().detectIPv4(ctx, NewFileSignals(ctx.Path), analysis)
	if len(analysis.Matches) != 1 || analysis.Matches[0].Text != "77.105.161.187" {
		t.Fatalf("version getter and endpoint context were conflated: %+v", analysis.Matches)
	}
}
