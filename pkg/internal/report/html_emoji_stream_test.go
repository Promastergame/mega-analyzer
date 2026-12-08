package report

import (
	"bytes"
	"strconv"
	"testing"
)

func TestResidualEmojiWriterMatchesWholeStringFilterAcrossChunkBoundaries(t *testing.T) {
	input := append([]byte("before 🔥⚡⭐ text "), []byte("<svg>ok</svg> ")...)
	input = append(input, 0xff, 0xf0, 0x9f, 0x94, 0xa5) // invalid byte + split emoji
	want := stripResidualEmoji(string(input))
	for _, chunkSize := range []int{1, 2, 3, 4, 7, 64} {
		t.Run(strconv.Itoa(chunkSize), func(t *testing.T) {
			var output bytes.Buffer
			writer := newResidualEmojiWriter(&output)
			for offset := 0; offset < len(input); offset += chunkSize {
				end := min(offset+chunkSize, len(input))
				if _, err := writer.Write(input[offset:end]); err != nil {
					t.Fatal(err)
				}
			}
			if err := writer.Flush(); err != nil {
				t.Fatal(err)
			}
			if got := output.String(); got != want {
				t.Fatalf("stream filter mismatch for chunk size %d\ngot  %q\nwant %q", chunkSize, got, want)
			}
		})
	}
}
