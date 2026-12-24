package pipeline

import (
	"context"
	"strings"
	"testing"

	"mega-analyzer/pkg/internal/apkloader"
)

func TestEmbeddedStaticStageLongInitializerCommitsCompleteTransaction(t *testing.T) {
	var source strings.Builder
	source.WriteString(`.class public Lfixture/Constants;
.super Ljava/lang/Object;
.field public static value:Ljava/lang/String;
.method static constructor <clinit>()V
 .registers 2
`)
	// Each pure builder allocates fresh values. A failed late allocation must
	// not leave a partial set of fields or permanently hide valid constants.
	for i := 0; i < 180; i++ {
		source.WriteString(` new-instance v0, Ljava/lang/StringBuilder;
 invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
 const-string v1, "complete-static-value"
 invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
 invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
 move-result-object v1
 sput-object v1, Lfixture/Constants;->value:Ljava/lang/String;
`)
	}
	source.WriteString(" return-void\n.end method\n")
	data, _, err := apkloader.AssembleSmaliText("Constants.smali", source.String(), 28)
	if err != nil {
		t.Fatal(err)
	}
	index, err := newEmbeddedDEXIndex(context.Background(), data, "constants.dex", true)
	if err != nil {
		t.Fatal(err)
	}
	merged := mergeEmbeddedStaticBundles(context.Background(), []*apkloader.OwnedDEXBundle{index.bundle})
	value, ok := merged.Statics.Resolve("Lfixture/Constants;->value:Ljava/lang/String;")
	if !ok || value.Kind != apkloader.StaticString || value.String != "complete-static-value" {
		t.Fatalf("bounded long initializer did not commit: %+v; outcomes=%+v", value, merged.StaticReconstruction.Outcomes)
	}
}

func TestEmbeddedStaticStageManyDistinctPureCallsCommit(t *testing.T) {
	var code []uint16
	for i := 0; i < 300; i++ {
		code = append(code, 0x0013, uint16(i), 0x1071, 0, 0, 0x010c, 0x0169, 0)
	}
	code = append(code, 0x000e)
	initializer := embeddedTestStringMethod("<clinit>", nil, 2, 0, code)
	initializer.ClassName, initializer.ReturnType = "Lfixture/Constants;", "V"
	initializer.References.Fields[0] = apkloader.Field{ClassName: initializer.ClassName, FieldName: "value", TypeName: "Ljava/lang/String;"}
	helper := embeddedTestStringMethod("decode", []string{"I"}, 1, 1, []uint16{0x001a, 0, 0x0011})
	helper.ClassName = initializer.ClassName
	helper.References.Strings[0] = "complete-static-value"
	initializer.References.Methods[0] = apkloader.Method{ClassName: helper.ClassName, MethodName: helper.MethodName, Parameters: helper.Parameters, ReturnType: helper.ReturnType}
	bundle := &apkloader.OwnedDEXBundle{
		Resolver:          apkloader.NewOwnedMethodResolver([]apkloader.OwnedDEXMethod{initializer, helper}),
		ClassInitializers: apkloader.NewOwnedClassInitResolver([]apkloader.OwnedClassInit{{ClassName: initializer.ClassName, Initializer: initializer.Descriptor()}}),
	}
	merged := mergeEmbeddedStaticBundles(context.Background(), []*apkloader.OwnedDEXBundle{bundle})
	value, ok := merged.Statics.Resolve(initializer.References.Fields[0].Descriptor())
	if !ok || value.Kind != apkloader.StaticString || value.String != "complete-static-value" {
		t.Fatalf("bounded helper calls did not commit: %+v; outcomes=%+v", value, merged.StaticReconstruction.Outcomes)
	}
}
