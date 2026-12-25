package pipeline

import (
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

const nativeSecretModelFixture = `.class public Lapp/Payment;
.super Ljava/lang/Object;
.field private upiPin:Ljava/lang/String;
.method public getValue()Ljava/lang/String;
 .locals 1
 iget-object v0, p0, Lapp/Payment;->upiPin:Ljava/lang/String;
 return-object v0
.end method`

const nativeSecretRequestFixture = `.class public Lapp/Request;
.super Ljava/lang/Object;
.field private value:Ljava/lang/String;
.method public constructor <init>(Ljava/lang/String;)V
 .locals 0
 invoke-direct {p0}, Ljava/lang/Object;-><init>()V
 iput-object p1, p0, Lapp/Request;->value:Ljava/lang/String;
 return-void
.end method`

const nativeSecretAPIFixture = `.class public interface abstract Lapp/Api;
.super Ljava/lang/Object;
.method public abstract submit(Lapp/Request;)V
 .annotation runtime Lretrofit2/http/POST;
  value = "payments"
 .end annotation
 .param p1
  .annotation runtime Lretrofit2/http/Body;
  .end annotation
 .end param
.end method`

const nativeSecretCallerFixture = `.class public Lapp/Submit;
.super Ljava/lang/Object;
.method public static send(Lapp/Payment;Lapp/Api;)V
 .locals 3
 invoke-virtual {p0}, Lapp/Payment;->getValue()Ljava/lang/String;
 move-result-object v1
 new-instance v0, Lapp/Request;
 invoke-direct/range {v0 .. v1}, Lapp/Request;-><init>(Ljava/lang/String;)V
 invoke-interface {p1, v0}, Lapp/Api;->submit(Lapp/Request;)V
 return-void
.end method`

func TestNativePaymentSecretBodyRequiresReturnedFieldStoredAndBoundToActualRequest(t *testing.T) {
	for _, tc := range []struct {
		name, model, request, caller string
		want                         bool
	}{
		{"bound_upi_pin", nativeSecretModelFixture, nativeSecretRequestFixture, nativeSecretCallerFixture, true},
		{"unused_secret_read", strings.Replace(nativeSecretModelFixture, " return-object v0", " const-string v0, \"help\"\n return-object v0", 1), nativeSecretRequestFixture, nativeSecretCallerFixture, false},
		{"generic_pin", strings.ReplaceAll(nativeSecretModelFixture, "upiPin", "pin"), nativeSecretRequestFixture, nativeSecretCallerFixture, false},
		{"discarding_constructor", nativeSecretModelFixture, strings.Replace(nativeSecretRequestFixture, " iput-object p1, p0, Lapp/Request;->value:Ljava/lang/String;", "", 1), nativeSecretCallerFixture, false},
		{"overwritten_getter_result", nativeSecretModelFixture, nativeSecretRequestFixture, strings.Replace(nativeSecretCallerFixture, " new-instance v0", " const-string v1, \"help\"\n new-instance v0", 1), false},
		{"different_request_argument", nativeSecretModelFixture, nativeSecretRequestFixture, strings.Replace(nativeSecretCallerFixture, "{p1, v0}", "{p1, v2}", 1), false},
		{"overwritten_request_field", nativeSecretModelFixture, nativeSecretRequestFixture, strings.Replace(nativeSecretCallerFixture, " invoke-interface", " const-string v1, \"help\"\n iput-object v1, v0, Lapp/Request;->value:Ljava/lang/String;\n invoke-interface", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := types.NewAnalysisResult("")
			bankingDispatchFixture(t, r, "Model.smali", tc.model)
			bankingDispatchFixture(t, r, "Request.smali", tc.request)
			bankingDispatchFixture(t, r, "Api.smali", nativeSecretAPIFixture)
			bankingDispatchFixture(t, r, "Submit.smali", tc.caller)
			got := nativePaymentSecretSubmissionFindings(r)
			if (len(got) == 1) != tc.want {
				t.Fatalf("body binding want=%v got=%+v", tc.want, got)
			}
		})
	}
}
