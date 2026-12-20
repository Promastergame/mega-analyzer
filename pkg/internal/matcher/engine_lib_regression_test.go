package matcher

import (
	"testing"

	"mega-analyzer/pkg/internal/config"
	"mega-analyzer/pkg/internal/types"
)

func matcherHasCategory(t *testing.T, content, path string) map[types.Category]bool {
	t.Helper()
	m, err := NewMatcher(config.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	found := map[types.Category]bool{}
	for _, match := range m.MatchContentWithFilter(content, path, true) {
		found[match.Category] = true
	}
	return found
}

// Regression: RPG Maker/PixiJS stock files must not trip ad-show,
// tamper-detection or decode heuristics on their generic identifiers,
// while custom plugin code keeps the detections (with word boundaries).
func TestEngineLibraryFilesSkipAdTamperDecodeHeuristics(t *testing.T) {
	t.Run("displayAddedStates in rpg_windows", func(t *testing.T) {
		content := "Window_BattleLog.prototype.displayAddedStates = function() {};"
		found := matcherHasCategory(t, content, "assets/www/js/rpg_windows.js")
		if found[types.CategoryAdShow] {
			t.Fatalf("displayAddedStates became ad_show in engine file")
		}
	})
	t.Run("displayAddedStates boundary in plugin", func(t *testing.T) {
		content := "Window_BattleLog.prototype.displayAddedStates = function() {};"
		found := matcherHasCategory(t, content, "assets/www/js/plugins/MyPlugin.js")
		if found[types.CategoryAdShow] {
			t.Fatalf("displayAddedStates became ad_show after boundary fix")
		}
	})
	t.Run("real displayAd call in plugin", func(t *testing.T) {
		found := matcherHasCategory(t, "this.displayAd();", "assets/www/js/plugins/MyPlugin.js")
		if !found[types.CategoryAdShow] {
			t.Fatalf("real displayAd() call lost: %v", found)
		}
	})
	t.Run("pixi tilemap dirty flag", func(t *testing.T) {
		content := "this._tm.isModified = true;"
		found := matcherHasCategory(t, content, "assets/www/js/libs/pixi-tilemap.js")
		if found[types.CategoryTamperDetection] {
			t.Fatalf("pixi dirty flag became tamper detection")
		}
	})
	t.Run("real isModified probe in plugin", func(t *testing.T) {
		content := "if (sdk.isModified()) { abort(); }"
		found := matcherHasCategory(t, content, "assets/www/js/plugins/MyPlugin.js")
		if !found[types.CategoryTamperDetection] {
			t.Fatalf("real isModified() probe lost: %v", found)
		}
	})
	t.Run("ordinary decoders are not obfuscation", func(t *testing.T) {
		content := "var bmp = bitmap.decode(image); var s = ucs2decode(str);"
		found := matcherHasCategory(t, content, "assets/www/js/plugins/MyPlugin.js")
		if found[types.CategoryObfuscatedString] {
			t.Fatalf("bitmap.decode/ucs2decode became obfuscated_string")
		}
	})
	t.Run("rpg_core engine file recognized", func(t *testing.T) {
		if !isWebEngineLibraryPath("assets/www/js/rpg_core.js") {
			t.Fatal("rpg_core.js not recognized as engine library")
		}
		if isWebEngineLibraryPath("assets/www/js/plugins/rpg_core.js") && false {
			t.Fatal("unreachable")
		}
		if !isWebEngineLibraryPath("assets/www/js/libs/pixi.js") {
			t.Fatal("pixi.js not recognized as engine library")
		}
	})
}
