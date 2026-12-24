package networkrefs

import "strings"

// These small, independently maintained sets define the scope of the brand
// resemblance heuristic. They are not a registry database or a public suffix
// list. Unsupported suffixes produce no resemblance hint.
const brandDirectSuffixes = " com org net io gov edu mil int app dev run info biz name pro xyz top online site club cloud shop store live me co ru su de nl fr us ca tv cc ws mobi cfd cyou ai tech google tk ml ga cf gq buzz work click link surf rest icu cam monster quest sbs mom space "

// Common country-code registration categories, deliberately listed per country
// rather than inferred from an arbitrary two-letter ending.
var brandCountryCategories = map[string]string{
	"au": " asn com edu gov id net org ",
	"cn": " ac com edu gov mil net org ",
	"in": " ac co edu firm gen gov ind mil net nic org res ",
	"jp": " ac ad co ed go gr lg ne or ",
	"uk": " ac co gov ltd me net org plc ",
}

// brandComparisonDomain selects a supported parent domain for a spelling hint.
// This is intentionally not an authoritative registrable-domain resolver. For
// ordinary suffixes, using the parent keeps hosted tenant names and misleading
// subdomains from donating a brand name. Country-code structures outside the
// explicit categories are skipped, including wildcard and geographic layouts.
func brandComparisonDomain(host string) (domain, suffix string) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if !IsRecoveredHostname(host) {
		return "", ""
	}
	labels := strings.Split(host, ".")
	last := len(labels) - 1
	tld := labels[last]
	suffixLabels := 1
	if categories, country := brandCountryCategories[tld]; country {
		if !strings.Contains(categories, " "+labels[last-1]+" ") {
			return "", ""
		}
		suffixLabels = 2
	} else if !strings.Contains(brandDirectSuffixes, " "+tld+" ") {
		return "", ""
	}
	if len(labels) <= suffixLabels {
		return "", ""
	}
	start := last - suffixLabels
	return strings.Join(labels[start:], "."), strings.Join(labels[start+1:], ".")
}
