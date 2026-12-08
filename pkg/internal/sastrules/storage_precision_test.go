package sastrules

import "testing"

func TestWorldAccessibleStorageRulesRequireExplicitModeNames(t *testing.T) {
	engine, err := NewEngineFromEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, code          string
		wantRead, wantWrite bool
	}{
		{
			name: "a nearby numeric constant is not the preference mode",
			code: `.method public prefs()V
    const/4 v0, 0x0
    invoke-virtual {p0, v1, v0}, Landroid/content/Context;->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;
    const/4 v2, 0x1
    return-void
.end method`,
		},
		{
			name:     "explicit world-readable mode remains visible",
			code:     `const v0, Landroid/content/Context;->MODE_WORLD_READABLE:I`,
			wantRead: true,
		},
		{
			name:      "explicit world-writeable mode remains visible",
			code:      `const v0, Landroid/content/Context;->MODE_WORLD_WRITABLE:I`,
			wantWrite: true,
		},
		{
			name: "both explicit world modes remain visible",
			code: `const v0, Landroid/content/Context;->MODE_WORLD_READABLE:I
const v1, Landroid/content/Context;->MODE_WORLD_WRITABLE:I`,
			wantRead:  true,
			wantWrite: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matches := engine.scanFile("smali/com/app/Store.smali", []byte(tc.code))
			foundRead, foundWrite := false, false
			for _, match := range matches {
				foundRead = foundRead || match.RuleID == "android_world_readable"
				foundWrite = foundWrite || match.RuleID == "android_world_writable"
			}
			if foundRead != tc.wantRead || foundWrite != tc.wantWrite {
				t.Fatalf("read=%v write=%v, want read=%v write=%v (matches: %+v)",
					foundRead, foundWrite, tc.wantRead, tc.wantWrite, matches)
			}
		})
	}
}
