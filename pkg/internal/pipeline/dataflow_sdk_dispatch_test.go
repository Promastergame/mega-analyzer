package pipeline

import (
	"context"
	"testing"

	"mega-analyzer/pkg/internal/dataflow"
	"mega-analyzer/pkg/internal/types"
)

func TestSDKOnlyUnresolvedDispatchStaysOutOfActionableDataflows(t *testing.T) {
	for _, appSource := range []bool{false, true} {
		program := dataflow.NewProgram(dataflow.DefaultConfig())
		result := types.NewAnalysisResult("fixture.apk")
		add := func(path, class string, method types.SmaliMethod, interfaces ...string) {
			parsed := &types.SmaliClass{Name: class, Interfaces: interfaces, Methods: []types.SmaliMethod{method}}
			program.AddClass(path, parsed)
			// SDK ownership is intentionally absent, as in results ingested
			// before late namespace classification.
			result.Files[path] = &types.FileAnalysis{Path: path, SmaliClass: parsed}
		}
		add("shared/Writer.smali", "shared.Writer", types.SmaliMethod{Name: "write", Params: "Ljava/lang/String;", ReturnType: "V", Access: types.AccessAbstract})
		for _, class := range []string{"com.google.android.exoplayer2.FileDataSource", "com.thoughtworks.xstream.persistence.AbstractFilePersistenceStrategy"} {
			add("smali/"+serviceClassDescriptor(class)+".smali", class, types.SmaliMethod{
				Name: "write", Params: "Ljava/lang/String;", ReturnType: "V", Access: types.AccessPublic,
				Body: []string{
					`invoke-virtual {v9, v8}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`,
					`move-result-object v5`,
					`new-instance v0, Ljava/io/FileInputStream;`,
					`invoke-direct {v0, p1}, Ljava/io/FileInputStream;-><init>(Ljava/lang/String;)V`,
					`return-void`,
				},
			}, "shared.Writer")
		}
		class := "com.google.ads.interactivemedia.v3.internal.zzks"
		if appSource {
			class = "app.Service"
		}
		add("smali/"+serviceClassDescriptor(class)+".smali", class, types.SmaliMethod{
			Name: "run", Params: "Landroid/content/Intent;", ReturnType: "V", Access: types.AccessPublic | types.AccessStatic,
			Body: []string{
				`const-string v1, "path"`,
				`invoke-virtual {p0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`,
				`move-result-object v0`,
				`invoke-interface {v8, v0}, Lshared/Writer;->write(Ljava/lang/String;)V`,
				// Keep this source method as a direct security boundary even
				// after SDK exclusions, without creating a tainted local sink.
				`const-string v2, "fixed"`,
				`new-instance v3, Ljava/io/File;`,
				`invoke-direct {v3, v2}, Ljava/io/File;-><init>(Ljava/lang/String;)V`,
				`return-void`,
			},
		})
		p := &Pipeline{dataFlow: program, result: result}
		p.runDataFlow(context.Background())
		if appSource {
			if len(result.DataFlows) != 2 || len(result.DataFlowObservations) != 0 {
				t.Fatalf("app boundary hidden by SDK sink ownership: %+v / %+v", result.DataFlows, result.DataFlowObservations)
			}
			continue
		}
		if len(result.DataFlows) != 0 || len(result.DataFlowObservations) != 2 {
			t.Fatalf("SDK dispatch candidates became app defects: %+v / %+v", result.DataFlows, result.DataFlowObservations)
		}
		for _, flow := range result.DataFlowObservations {
			if flow.InputContext != "sdk_unresolved_dispatch" || flow.Severity != "info" {
				t.Fatalf("SDK dispatch diagnostic lost context: %+v", flow)
			}
		}
		if result.DataFlowStats.Findings != 0 || result.DataFlowStats.InformationalFlows != 2 {
			t.Fatalf("actionable dataflow counters disagree: %+v", result.DataFlowStats)
		}
	}
}
