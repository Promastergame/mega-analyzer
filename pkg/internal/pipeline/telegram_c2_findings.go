package pipeline

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"mega-analyzer/pkg/internal/finding"
	"mega-analyzer/pkg/internal/types"
)

// telegramBotC2Pattern matches a hardcoded Telegram Bot API call: bot id,
// token and a method that actually moves data (messages, documents, photos)
// or reads commands (getUpdates). Shipping a live bot token in the payload
// turns api.telegram.org into the malware's no-infrastructure control plane —
// observed on the multi-stage dropper sample: the recovered stage beaconed to
// https://api.telegram.org/bot<id>:<token>/sendMessage.
var telegramBotC2Pattern = regexp.MustCompile(`(?i)api\.telegram\.org/bot(\d+):([A-Za-z0-9_-]{30,})/(sendMessage|sendDocument|sendPhoto|sendVideo|getUpdates)`)

// telegramBotC2Findings raises the hardcoded Telegram Bot C2 channel into its
// own CRITICAL finding. The URL used to sit as the third line inside
// recovered.stage_endpoints — same weight as any other constant — although
// the bot token is both a C2 channel and a live credential.
func telegramBotC2Findings(result *types.AnalysisResult) []finding.Finding {
	if result == nil || len(result.Files) == 0 {
		return nil
	}
	type hit struct {
		url   string
		files []string
	}
	byURL := make(map[string]*hit)
	paths := make([]string, 0, len(result.Files))
	for path := range result.Files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		fa := result.Files[path]
		if fa == nil || !fa.IsAppCode {
			continue
		}
		for _, m := range fa.Matches {
			candidate := firstNonEmpty(m.Pattern, m.Text)
			if candidate == "" {
				continue
			}
			loc := telegramBotC2Pattern.FindString(candidate)
			if loc == "" {
				continue
			}
			h := byURL[strings.ToLower(loc)]
			if h == nil {
				h = &hit{url: loc}
				byURL[strings.ToLower(loc)] = h
			}
			if len(h.files) < 4 {
				h.files = append(h.files, classNameFromRecoveredPath(path))
			}
		}
	}
	if len(byURL) == 0 {
		return nil
	}
	urls := make([]string, 0, len(byURL))
	for _, h := range byURL {
		urls = append(urls, h.url)
	}
	sort.Strings(urls)
	var evidence []string
	for _, u := range urls {
		h := byURL[strings.ToLower(u)]
		evidence = append(evidence, fmt.Sprintf("%s — referenced by %s", u, strings.Join(h.files, ", ")))
	}
	description := fmt.Sprintf(
		"Hardcoded Telegram Bot API endpoint with a live bot token: %s. The token lets the payload push victim data (messages, documents, photos) to the operator's chat and poll for commands - the Bot API acts as a no-infrastructure C2 that blends into legitimate Telegram traffic. The token itself is a credential IOC: reporting the bot to @spambot/@notoscam revokes the channel.",
		strings.Join(urls, ", "))
	item := finding.FromLegacy(finding.LegacyInput{
		RuleID: "module.telegram_bot_c2", Detector: "recovered_code_ioc", Kind: finding.KindMalware,
		Category: "network_indicators", Title: "Telegram Bot C2 exfiltration (hardcoded bot token)",
		Description: description, Severity: "critical", Confidence: 0.9,
		EvidenceType: "telegram_bot_c2", Evidence: strings.Join(evidence, "; "),
	})
	for _, u := range urls {
		h := byURL[strings.ToLower(u)]
		loc := finding.Location{}
		if len(h.files) > 0 {
			loc.Class = h.files[0]
		}
		item.Evidence = append(item.Evidence, finding.NewEvidence("telegram_bot_c2", "Bot API call with embedded token", u, loc))
	}
	item.Explanation = &finding.Explanation{Status: "heuristic", Summary: description,
		Limitations: []string{"A constant URL does not prove the request was ever issued; it is an IOC for matching, not a traffic record."}}
	return []finding.Finding{item}
}
