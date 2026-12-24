package logger

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The console keeps its colors; the log file on disk must stay plain text.
func TestLogFileHasNoANSIColors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.log")
	l, err := New(Config{Level: DebugLevel, OutputPath: path, DisableConsole: true})
	if err != nil {
		t.Fatal(err)
	}
	l.Info("plain message", "key", "value")
	l.Warn("warned")
	l.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if bytes.ContainsRune(data, 0x1b) {
		t.Fatalf("log file must not contain ANSI escapes: %q", content)
	}
	for _, want := range []string{" INF ", "[logger.go:", "plain message", "{key=value}", " WRN ", "warned"} {
		if !strings.Contains(content, want) {
			t.Errorf("log file missing %q: %q", want, content)
		}
	}
}

func TestStripANSI(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"\033[32mINF\033[0m hello", "INF hello"},
		{"a\033[90m{\033[36mk=v\033[90m}\033[0mb", "a{k=v}b"},
		{"no escapes", "no escapes"},
		{"\033[", ""},                          // truncated sequence
		{"\033[0", ""},                         // truncated sequence without final byte
		{"\033]8;;link\007x", "]8;;link\007x"}, // non-CSI escape: only the ESC byte is dropped
	} {
		if got := string(stripANSI(nil, []byte(tc.in))); got != tc.want {
			t.Errorf("stripANSI(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
