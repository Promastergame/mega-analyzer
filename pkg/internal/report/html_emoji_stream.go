package report

import (
	"bufio"
	"io"
	"unicode/utf8"
)

// residualEmojiWriter applies stripResidualEmoji while HTML is generated,
// keeping report export memory bounded instead of buffering and copying the
// complete HTML document.
type residualEmojiWriter struct {
	dst     *bufio.Writer
	pending []byte
}

func newResidualEmojiWriter(dst io.Writer) *residualEmojiWriter {
	return &residualEmojiWriter{dst: bufio.NewWriterSize(dst, 64<<10)}
}

func (w *residualEmojiWriter) WriteString(s string) (int, error) {
	return w.Write([]byte(s))
}

func (w *residualEmojiWriter) Write(p []byte) (int, error) {
	n := len(p)
	data := p
	if len(w.pending) != 0 {
		data = make([]byte, 0, len(w.pending)+len(p))
		data = append(data, w.pending...)
		data = append(data, p...)
		w.pending = w.pending[:0]
	}
	for i := 0; i < len(data); {
		if !utf8.FullRune(data[i:]) {
			w.pending = append(w.pending, data[i:]...)
			break
		}
		r, size := utf8.DecodeRune(data[i:])
		i += size
		if isResidualEmojiRune(r) {
			continue
		}
		if r == utf8.RuneError && size == 1 && data[i-size] >= utf8.RuneSelf {
			if _, err := w.dst.WriteRune(r); err != nil {
				return 0, err
			}
			continue
		}
		if _, err := w.dst.Write(data[i-size : i]); err != nil {
			return 0, err
		}
	}
	return n, nil
}

func (w *residualEmojiWriter) Flush() error {
	for len(w.pending) != 0 {
		r, size := utf8.DecodeRune(w.pending)
		if !isResidualEmojiRune(r) {
			if r == utf8.RuneError && size == 1 && w.pending[0] >= utf8.RuneSelf {
				if _, err := w.dst.WriteRune(r); err != nil {
					return err
				}
			} else if _, err := w.dst.Write(w.pending[:size]); err != nil {
				return err
			}
		}
		w.pending = w.pending[size:]
	}
	return w.dst.Flush()
}
