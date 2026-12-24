package networkrefs

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/parser"
)

const metadataStatusFixture = `.class public Lapp/Status;
.super Ljava/lang/Object;
.method public static a(Ljava/lang/String;)Ljava/lang/String;
.registers 6
const-string v4, "0.6.0.0"
if-eqz p0, :replace
const-string v4, "0.2.0.0"
:replace
const-string v3, "@gw_adnetstatus@"
invoke-static {p0, v3, v4}, Lapp/Replace;->a(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;
move-result-object v0
return-object v0
.end method`

const metadataVersionFixture = `.class public Lapp/Version;
.super Ljava/lang/Object;
.field private final a:Ljava/lang/String;
.method public constructor <init>()V
.registers 2
const-string v0, "7.3.0.5"
iput-object v0, p0, Lapp/Version;->a:Ljava/lang/String;
invoke-static {}, Ljava/lang/System;->currentTimeMillis()J
move-result-wide v0
return-void
.end method
.method public b()Ljava/lang/String;
.registers 3
const-string v0, "7.3.0.5"
invoke-static {v0}, Landroid/text/TextUtils;->isEmpty(Ljava/lang/CharSequence;)Z
move-result v1
if-eqz v1, :done
const-string v0, ""
:done
return-object v0
.end method
.method public c()Lorg/json/JSONObject;
.registers 4
new-instance v0, Lorg/json/JSONObject;
invoke-direct {v0}, Lorg/json/JSONObject;-><init>()V
const-string v1, "ad_sdk_version"
invoke-virtual {p0}, Lapp/Version;->b()Ljava/lang/String;
move-result-object v2
invoke-virtual {v0, v1, v2}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;
return-object v0
.end method`

const mediationVersionFixture = `.class public Lapp/Initializer;
.super Ljava/lang/Object;
.method public initialize()V
.registers 3
const-string v1, "GOOGLE:6.20.0.0"
invoke-interface {v0, v1}, Lcom/facebook/ads/AudienceNetworkAds$InitSettingsBuilder;->withMediationService(Ljava/lang/String;)Lcom/facebook/ads/AudienceNetworkAds$InitSettingsBuilder;
move-result-object v0
return-void
.end method`

const crashSDKVersionFixture = `.class public Lapp/Crash;
.super Ljava/lang/Object;
.method public init()V
.registers 7
const-string v1, "sdk_version"
const-string v6, "7.3.0.5"
invoke-virtual {v5, v1, v6}, Lcom/apm/insight/MonitorCrash;->addTags(Ljava/lang/String;Ljava/lang/String;)Lcom/apm/insight/MonitorCrash;
return-void
.end method`

func TestSmaliMetadataAddressesRequireConnectedConsumers(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		want       int
	}{
		{"protocol status alternatives", metadataStatusFixture, 2},
		{"mediation version identifier", mediationVersionFixture, 1},
		{"named version getter", strings.Replace(metadataVersionFixture, "public b()", "public getAdapterVersion()", 1), 2},
		{"mediation identifier also resolved", strings.Replace(mediationVersionFixture, "return-void", "invoke-static {v1}, Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;\nreturn-void", 1), 0},
		{"unrelated mediation method", strings.ReplaceAll(mediationVersionFixture, "withMediationService", "withServerHost"), 0},
		{"different metadata key", strings.ReplaceAll(metadataStatusFixture, "@gw_adnetstatus@", "@server_ip@"), 0},
		{"status also used as host", strings.Replace(metadataStatusFixture, "return-object v0", "invoke-static {v4}, Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;\nreturn-object v0", 1), 0},
		{"status key register overwritten", strings.Replace(metadataStatusFixture, "invoke-static {p0, v3, v4}", "move-object v3, p0\ninvoke-static {p0, v3, v4}", 1), 0},
		{"resolved version getter and unused private final field", metadataVersionFixture, 2},
		{"obfuscated getter without version slot", strings.ReplaceAll(metadataVersionFixture, "ad_sdk_version", "server_ip"), 0},
		{"getter result also used as host", strings.Replace(metadataVersionFixture, "invoke-virtual {v0, v1, v2}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;", "invoke-virtual {v0, v1, v2}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;\ninvoke-static {v2}, Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;", 1), 0},
		{"version literal also used as host", strings.Replace(metadataVersionFixture, "invoke-static {v0}, Landroid/text/TextUtils;", "invoke-static {v0}, Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;\ninvoke-static {v0}, Landroid/text/TextUtils;", 1), 0},
		{"crash SDK version tag", crashSDKVersionFixture, 1},
		{"crash SDK version tag also used as host", strings.Replace(crashSDKVersionFixture, "return-void", "invoke-static {v6}, Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;\nreturn-void", 1), 0},
		{"field used as host retains its initializer", metadataVersionFixture + `
.method public d()Ljava/net/InetAddress;
.registers 2
iget-object v0, p0, Lapp/Version;->a:Ljava/lang/String;
invoke-static {v0}, Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;
move-result-object v0
return-object v0
.end method`, 1},
		{"constructor also uses literal as host", strings.Replace(metadataVersionFixture, "invoke-static {}, Ljava/lang/System;", "invoke-static {v0}, Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;\ninvoke-static {}, Ljava/lang/System;", 1), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			class, err := parser.NewSmaliParser(tc.code).Parse()
			if err != nil {
				t.Fatal(err)
			}
			got := SmaliMetadataAddressLines(class)
			if len(got) != tc.want {
				t.Fatalf("metadata-only literals=%v, want %d", got, tc.want)
			}
		})
	}
}

func TestSmaliMetadataVersionDuplicateAcrossInitAndTags(t *testing.T) {
	const code = `.class public Lapp/Crash;
.super Ljava/lang/Object;
.method public init()V
.registers 8
const-string v6, "7.3.0.5"
invoke-static {v6}, Lcom/apm/insight/MonitorCrash;->initSDK(Ljava/lang/String;)V
const-string v1, "sdk_version"
const-string v6, "7.3.0.5"
invoke-virtual {v5, v1, v6}, Lcom/apm/insight/MonitorCrash;->addTags(Ljava/lang/String;Ljava/lang/String;)Lcom/apm/insight/MonitorCrash;
return-void
.end method`
	class, err := parser.NewSmaliParser(code).Parse()
	if err != nil {
		t.Fatal(err)
	}
	if got := SmaliMetadataAddressLines(class); len(got) != 2 {
		t.Fatalf("duplicate initSDK/tag version literals were not classified: %v", got)
	}
}

func TestSmaliMetadataVersionDuplicateKeepsTransportUse(t *testing.T) {
	const code = `.class public Lapp/Crash;
.super Ljava/lang/Object;
.method public init()V
.registers 8
const-string v6, "7.3.0.5"
invoke-static {v6}, Lcom/apm/insight/MonitorCrash;->initSDK(Ljava/lang/String;)V
const-string v1, "sdk_version"
const-string v6, "7.3.0.5"
invoke-virtual {v5, v1, v6}, Lcom/apm/insight/MonitorCrash;->addTags(Ljava/lang/String;Ljava/lang/String;)Lcom/apm/insight/MonitorCrash;
invoke-static {v6}, Ljava/net/InetAddress;->getByName(Ljava/lang/String;)Ljava/net/InetAddress;
return-void
.end method`
	class, err := parser.NewSmaliParser(code).Parse()
	if err != nil {
		t.Fatal(err)
	}
	if got := SmaliMetadataAddressLines(class); len(got) != 0 {
		t.Fatalf("transport use must keep duplicate version literals as IOC: %v", got)
	}
}

func TestMetadataAddressMarkingSurvivesSlimmingWithoutNewInferences(t *testing.T) {
	const code = `.class public Lapp/Versions;
.super Ljava/lang/Object;
.method public getSdkVersion()Ljava/lang/String;
.registers 1
const-string v0, "7.3.0.5"
return-object v0
.end method
.method public getVersionName()Ljava/lang/String;
.registers 1
const-string v0, "203.0.113.42"
const/4 v0, 0
return-object v0
.end method
.method public empty()Ljava/lang/String;
.registers 1
const-string v0, ""
return-object v0
.end method`
	class, err := parser.NewSmaliParser(code).Parse()
	if err != nil {
		t.Fatal(err)
	}
	MarkSmaliMetadataAddresses(class)
	for i := range class.Methods {
		class.Methods[i].Body, class.Methods[i].Instructions = nil, nil
	}
	MarkSmaliMetadataAddresses(class)
	for i, method := range class.Methods {
		if got, want := method.StringConsts[0].Flags.IsMetadataAddress(), i == 0; got != want {
			t.Errorf("%s metadata flag=%v, want %v", method.Name, got, want)
		}
	}
	if got := SmaliMetadataAddressLines(class); len(got) != 0 {
		t.Fatalf("slimmed instructions must not establish new metadata classifications: %v", got)
	}
}
