package report

import (
	"fmt"

	"mega-analyzer/pkg/internal/rating"
)

func riskScoreLegend(lang Language) string {
	return lang.pick("All indices use a 0–100 scale. Categories combine the strongest finding with corroborating findings, subject to coverage ceilings. The overall index is the highest category index. Malware and vulnerabilities apply the same calculation separately to each finding kind.",
		"Все индексы используют шкалу 0–100. Категория учитывает наиболее серьёзную находку и подтверждающие находки; неполнота проверки ограничивает верхнюю оценку. Общий индекс равен максимальному индексу категории. Для вредоносного кода и уязвимостей тот же расчёт применяется отдельно к каждому виду находок.")
}

func (r *HTMLReporter) buildDomainScores(w htmlWriter, profile *rating.RiskProfile) {
	lang := r.mdOpts.Language
	w.WriteString(`<div class="domain-scores">`)
	values := []struct {
		label, icon string
		score       int
	}{
		{lang.pick("Vulnerabilities", "Уязвимости"), "shield", 0},
		{lang.pick("Malware", "Вредоносный код"), "alert-triangle", 0},
	}
	available := profile != nil && profile.Scores != nil
	if available {
		values[0].score = profile.Scores.Vulnerabilities
		values[1].score = profile.Scores.Malware
	}
	for _, v := range values {
		fmt.Fprintf(w, `<div class="domain-score"><span class="domain-label">%s %s</span>`, icon(v.icon), v.label)
		if available {
			fmt.Fprintf(w, `<strong>%d<small> / 100</small></strong><meter min="0" max="100" value="%d" aria-label="%s"></meter>`, v.score, v.score, v.label)
		} else {
			fmt.Fprintf(w, `<span class="score-unavailable">%s</span>`, lang.pick("Unavailable", "Нет данных"))
		}
		w.WriteString("</div>")
	}
	w.WriteString("</div>")
}
