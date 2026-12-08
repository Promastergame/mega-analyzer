package pipeline

import (
	"bytes"
	"context"
	"testing"

	"mega-analyzer/pkg/internal/types"
)

func TestNearbyPortForIPRecoversSmaliHexPort(t *testing.T) {
	content := []byte(`const-string v0, "77.105.161.187"
const/16 v1, 0x1012
invoke-direct {v0, v1}, Ljava/net/Socket;-><init>(Ljava/lang/String;I)V`)
	start := bytes.Index(content, []byte("77.105.161.187"))
	if start < 0 {
		t.Fatal("fixture address missing")
	}
	if got := nearbyPortForIP(content, start, start+len("77.105.161.187")); got != "4114" {
		t.Fatalf("nearbyPortForIP = %q, want 4114", got)
	}
}

func TestIPv4FindingRetainsNearbyPort(t *testing.T) {
	content := []byte(`const-string v0, "77.105.161.187"
const/16 v1, 0x1012
invoke-direct {v0, v1}, Ljava/net/Socket;-><init>(Ljava/lang/String;I)V`)
	ctx := &FileDetectContext{
		Ctx:          context.Background(),
		Content:      content,
		ContentLower: bytes.ToLower(content),
		Path:         "smali/Support$SocketInfo.smali",
		LineOffsets:  types.NewLineOffsets(content),
	}
	analysis := &types.FileAnalysis{Path: ctx.Path}
	NewThreatIndicatorsDetector().detectIPv4(ctx, NewFileSignals(ctx.Path), analysis)
	for _, match := range analysis.Matches {
		if match.Category == types.CategoryHardcodedIP && match.Pattern == "77.105.161.187" {
			if got := match.Metadata["port"]; got != "4114" {
				t.Fatalf("IP metadata port = %q, want 4114", got)
			}
			if !bytes.Contains([]byte(match.Context), []byte("4114")) {
				t.Fatalf("IP context omitted port: %q", match.Context)
			}
			return
		}
	}
	t.Fatal("hardcoded IP match not found")
}
