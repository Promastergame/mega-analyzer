package dataflow

import (
	"context"
	"testing"
)

func addExpensiveAuditSink(p *Program, className string, padding int) {
	body := []string{
		`.locals 3`,
		`invoke-virtual {p0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;`,
		`move-result-object v0`,
	}
	for i := 0; i < padding; i++ {
		body = append(body, "nop")
	}
	body = append(body, `invoke-virtual {v2, v0}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;`, "return-void")
	addMethod(p, className, "run", "Landroid/content/Intent;", "V", true, body...)
}

func TestAuditRetriesLargerSlicesAfterOtherSinks(t *testing.T) {
	config := DefaultConfig()
	config.MaxSliceSteps = 12000
	p := NewProgram(config)
	addExpensiveAuditSink(p, "Lapp/A;", 4300)
	addExpensiveAuditSink(p, "Lapp/Z;", 0)
	r := p.Analyze(context.Background())
	if r.Stats.LimitReached || r.Stats.SliceLimitReached || r.Stats.SlicesTruncated != 0 {
		t.Fatalf("a completed retry remained marked incomplete: %+v", r.Stats)
	}
	if len(r.Findings) != 2 || r.Stats.SinksVisited != 2 || r.Stats.Flows != 2 {
		t.Fatalf("retry duplicated or lost sink evidence: findings=%+v stats=%+v", r.Findings, r.Stats)
	}
	if r.Stats.SliceSteps <= 4096 || r.Stats.SliceSteps > config.MaxSliceSteps {
		t.Fatalf("retry bypassed the shared whole-run budget: %+v", r.Stats)
	}
}

func TestAuditRetryCannotStarveLaterCriticalSinkOrResetRunBudget(t *testing.T) {
	config := DefaultConfig()
	config.MaxSliceSteps = 5000
	p := NewProgram(config)
	addExpensiveAuditSink(p, "Lapp/A;", 4300)
	addExpensiveAuditSink(p, "Lapp/Z;", 0)
	r := p.Analyze(context.Background())
	if !r.Stats.LimitReached || !r.Stats.SliceLimitReached || r.Stats.SlicesTruncated != 1 || r.Stats.SliceSteps > config.MaxSliceSteps || r.Stats.SinksVisited != 2 {
		t.Fatalf("unresolved retry concealed a limit or bypassed fairness: %+v", r.Stats)
	}
	if len(r.Findings) != 1 || r.Findings[0].Location.Method != "Lapp/Z;->run(Landroid/content/Intent;)V" {
		t.Fatalf("retry starved the later simple sink: %+v", r.Findings)
	}
}

func TestAuditRetryRespectsConfiguredHardSinkCeiling(t *testing.T) {
	config := DefaultConfig()
	config.MaxSliceSteps = 20000
	config.MaxSliceStepsPerSink = 4200
	p := NewProgram(config)
	addExpensiveAuditSink(p, "Lapp/A;", 4300)
	r := p.Analyze(context.Background())
	if !r.Stats.LimitReached || r.Stats.SlicesTruncated != 1 || len(r.Findings) != 0 || r.Stats.SliceSteps > 4096+4200 {
		t.Fatalf("retry ignored the explicit sink ceiling: %+v / %+v", r.Stats, r.Findings)
	}
}
