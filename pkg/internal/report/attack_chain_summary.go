package report

import (
	"fmt"

	"mega-analyzer/pkg/internal/types"
)

func (r *HTMLReporter) buildAttackChainSummary(sb htmlWriter) {
	summary := types.SummarizeAttackChains(r.result)
	if r.result == nil || r.result.AttackChainSummary == nil && !summary.ReachabilityAssessed {
		return
	}
	sb.WriteString(`<div class="analysis-coverage attack-chain-summary">`)
	if summary.Status == "complete" {
		fmt.Fprintf(sb, `<p>`+r.mdOpts.Language.pick("Attack chains: %d · Correlated findings: %d", "Цепочки атак: %d · Коррелированные находки: %d")+`</p>`, summary.AttackChains, summary.CorrelatedFindings)
	} else {
		sb.WriteString(`<p>` + r.mdOpts.Language.pick("Attack-chain correlation: not run.", "Корреляция цепочек атак не выполнялась.") + `</p>`)
	}
	if summary.ReachabilityAssessed {
		fmt.Fprintf(sb, `<p>`+r.mdOpts.Language.pick("Findings reachable from static entry points: %d", "Находки, достижимые от статических точек входа: %d")+`</p>`, summary.ReachableFindings)
	}
	sb.WriteString(`<p>` + r.mdOpts.Language.pick("Static reachability describes an entry-to-finding path. Attack chains require a matching sequence of evidence; reachability alone does not establish a chain or runtime execution.", "Статическая достижимость означает путь от точки входа до находки. Цепочка атак требует соответствующей последовательности свидетельств; достижимость сама по себе не подтверждает цепочку или выполнение на устройстве.") + `</p></div>`)
}
