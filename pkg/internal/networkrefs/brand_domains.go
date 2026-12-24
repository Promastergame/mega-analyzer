package networkrefs

import "strings"

var brandDomains = [...]string{
	"amazon.com", "android.com", "apple.com", "cloudflare.com", "facebook.com",
	"github.com", "google.com", "gstatic.com", "microsoft.com", "mozilla.org",
	"office.com", "paypal.com", "samsung.com", "whatsapp.com", "youtube.com",
}

// SimilarBrandDomain returns an offline spelling resemblance hint within the
// local domain policy's supported suffixes. It does not establish ownership or
// intent, and unsupported domain structures produce no hint.
func SimilarBrandDomain(host string) string {
	domain, suffix := brandComparisonDomain(host)
	if domain == "" {
		return ""
	}
	// Microsoft's tenant namespace is an official service parent, not a
	// two-character misspelling of microsoft.com. Tenant labels stay ignored.
	if domain == "onmicrosoft.com" {
		return ""
	}
	label, _, _ := strings.Cut(domain, ".")
	best, bestDistance := "", 3
	for _, official := range brandDomains {
		name, officialSuffix, _ := strings.Cut(official, ".")
		if label == name {
			return ""
		}
		// A single edit is useful across suffixes. Use two only for longer
		// brands under the same suffix to limit ordinary name collisions.
		limit := 1
		if len(name) >= 9 && suffix == officialSuffix {
			limit = 2
		}
		if len(label)-len(name) > limit || len(name)-len(label) > limit {
			continue
		}
		if distance := labelEditDistance(label, name); distance <= limit && distance < bestDistance {
			best, bestDistance = official, distance
		}
	}
	return best
}

func labelEditDistance(a, b string) int {
	var row [64]int // DNS labels have at most 63 ASCII bytes.
	for j := 0; j <= len(b); j++ {
		row[j] = j
	}
	for i := 0; i < len(a); i++ {
		diagonal := row[0]
		row[0]++
		for j := 0; j < len(b); j++ {
			above := row[j+1]
			cost := 1
			if a[i] == b[j] {
				cost = 0
			}
			row[j+1] = min(above+1, row[j]+1, diagonal+cost)
			diagonal = above
		}
	}
	return row[len(b)]
}

func KnownHostRole(host string) string {
	if role := ResolverRole(host); role != "" {
		return role
	}
	switch host {
	case "connectivitycheck.gstatic.com", "connectivitycheck.android.com":
		return "Google connectivity-check service"
	case "www.google.com":
		return "Google web service"
	case "pagead2.googlesyndication.com":
		return "Google Ads service"
	case "api.telegram.org":
		// The Bot API is repeatedly abused as a no-infrastructure C2/exfil
		// channel: a hardcoded bot token turns a legitimate-looking host into
		// the malware's control plane.
		return "Telegram Bot API - common malware C2/exfiltration channel"
	}
	return ""
}
