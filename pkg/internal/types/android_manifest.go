package types

import "mega-analyzer/pkg/internal/manifestaudit"

// ManifestDeepLink is a parsed custom VIEW intent filter, retained independently
// of vulnerability matching so safe declarations also appear in the inventory.
type ManifestDeepLink = manifestaudit.DeepLinkEntry
