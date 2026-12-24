package gameformats

import (
	"encoding/binary"
	"errors"
	"math/big"
	"strconv"
	"strings"
)

// Minimal, bounded pickle reader for the Ren'Py RPA index subset.
//
// The RPA index is a Python pickle of {filename: [(offset, size, prefix)]}.
// Running real unpickling on untrusted data would execute code, so this
// reader only supports data opcodes (strings, ints, tuples, lists, dicts,
// memo) and rejects everything else. No globals, no calls, no imports.

var errPickle = errors.New("gameformats: unsupported or malformed pickle index")

type pickleReader struct {
	b    []byte
	pos  int
	memo map[int]any
	ops  int
}

type pickleMark struct{}

var pickleMarkV = &pickleMark{}

func parsePickleSubset(data []byte) (any, error) {
	r := &pickleReader{b: data, memo: map[int]any{}}
	var stack []any
	push := func(v any) { stack = append(stack, v) }
	pop := func() (any, error) {
		if len(stack) == 0 {
			return nil, errPickle
		}
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return v, nil
	}
	popMark := func() ([]any, error) {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i] == any(pickleMarkV) {
				items := stack[i+1:]
				stack = stack[:i]
				return items, nil
			}
		}
		return nil, errPickle
	}
	markPairs := func(items []any) (map[any]any, error) {
		if len(items)%2 != 0 {
			return nil, errPickle
		}
		m := make(map[any]any, len(items)/2)
		for i := 0; i < len(items); i += 2 {
			m[items[i]] = items[i+1]
		}
		return m, nil
	}

	for {
		r.ops++
		if r.ops > 4_000_000 || r.pos >= len(r.b) {
			return nil, errPickle
		}
		op := r.b[r.pos]
		r.pos++
		switch op {
		case 0x80, 0x95: // PROTO / FRAME
			n := 1
			if op == 0x95 {
				n = 8
			}
			if _, err := r.take(n); err != nil {
				return nil, err
			}
		case '.': // STOP
			if len(stack) == 0 {
				return nil, errPickle
			}
			return stack[len(stack)-1], nil
		case '(': // MARK
			push(pickleMarkV)
		case ')':
			push([]any{})
		case ']':
			push([]any{})
		case '}':
			push(map[any]any{})
		case 'N':
			push(nil)
		case '\x88':
			push(int64(1))
		case '\x89':
			push(int64(0))
		case '0': // POP
			if _, err := pop(); err != nil {
				return nil, err
			}
		case '1': // POP_MARK
			if _, err := popMark(); err != nil {
				return nil, err
			}
		case '2':
			if len(stack) == 0 {
				return nil, errPickle
			}
			push(stack[len(stack)-1])
		case 'I': // INT (line; 01/00 are bools in old protocols)
			s, err := r.line()
			if err != nil {
				return nil, err
			}
			if s == "01" {
				push(int64(1))
				break
			}
			if s == "00" {
				push(int64(0))
				break
			}
			v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
			if err != nil {
				return nil, errPickle
			}
			push(v)
		case 'L': // LONG (line, trailing L)
			s, err := r.line()
			if err != nil {
				return nil, err
			}
			v, ok := new(big.Int).SetString(strings.TrimSuffix(strings.TrimSpace(s), "L"), 10)
			if !ok || !v.IsInt64() {
				return nil, errPickle
			}
			push(v.Int64())
		case 'K': // BININT1
			b, err := r.take(1)
			if err != nil {
				return nil, err
			}
			push(int64(b[0]))
		case 'M': // BININT2
			b, err := r.take(2)
			if err != nil {
				return nil, err
			}
			push(int64(binary.LittleEndian.Uint16(b)))
		case 'J': // BININT
			b, err := r.take(4)
			if err != nil {
				return nil, err
			}
			push(int64(int32(binary.LittleEndian.Uint32(b))))
		case '\x8a': // LONG1
			nb, err := r.take(1)
			if err != nil {
				return nil, err
			}
			b, err := r.take(int(nb[0]))
			if err != nil {
				return nil, err
			}
			push(longBytesToInt64(b))
		case '\x8b': // LONG4
			nb, err := r.take(4)
			if err != nil {
				return nil, err
			}
			b, err := r.take(int(binary.LittleEndian.Uint32(nb)))
			if err != nil {
				return nil, err
			}
			push(longBytesToInt64(b))
		case 'S': // STRING (python repr, quoted)
			s, err := r.line()
			if err != nil {
				return nil, err
			}
			push(unescapePythonQuoted(s))
		case 'T': // BINSTRING
			v, err := r.bytesSized(4, true)
			if err != nil {
				return nil, err
			}
			push(v)
		case 'U': // SHORT_BINSTRING
			v, err := r.bytesSized(1, false)
			if err != nil {
				return nil, err
			}
			push(v)
		case 'V': // UNICODE (escaped line)
			s, err := r.line()
			if err != nil {
				return nil, err
			}
			push(unescapePythonQuoted("\"" + s + "\""))
		case 'X': // BINUNICODE
			v, err := r.bytesSized(4, false)
			if err != nil {
				return nil, err
			}
			push(v)
		case '\x8c': // SHORT_BINUNICODE
			v, err := r.bytesSized(1, false)
			if err != nil {
				return nil, err
			}
			push(v)
		case 'B': // BINBYTES
			v, err := r.bytesSized(4, false)
			if err != nil {
				return nil, err
			}
			push(v)
		case 'C': // SHORT_BINBYTES
			v, err := r.bytesSized(1, false)
			if err != nil {
				return nil, err
			}
			push(v)
		case 't': // TUPLE
			items, err := popMark()
			if err != nil {
				return nil, err
			}
			push(items)
		case '\x85':
			v, err := pop()
			if err != nil {
				return nil, err
			}
			push([]any{v})
		case '\x86':
			b, err := pop()
			if err != nil {
				return nil, err
			}
			a, err := pop()
			if err != nil {
				return nil, err
			}
			push([]any{a, b})
		case '\x87':
			c, err := pop()
			if err != nil {
				return nil, err
			}
			b, err := pop()
			if err != nil {
				return nil, err
			}
			a, err := pop()
			if err != nil {
				return nil, err
			}
			push([]any{a, b, c})
		case 'l': // LIST
			items, err := popMark()
			if err != nil {
				return nil, err
			}
			push(items)
		case 'a': // APPEND
			v, err := pop()
			if err != nil {
				return nil, err
			}
			lst, err := pop()
			if err != nil {
				return nil, err
			}
			arr, ok := lst.([]any)
			if !ok {
				return nil, errPickle
			}
			push(append(arr, v))
		case 'e': // APPENDS
			items, err := popMark()
			if err != nil {
				return nil, err
			}
			lst, err := pop()
			if err != nil {
				return nil, err
			}
			arr, ok := lst.([]any)
			if !ok {
				return nil, errPickle
			}
			push(append(arr, items...))
		case 'd': // DICT
			items, err := popMark()
			if err != nil {
				return nil, err
			}
			m, err := markPairs(items)
			if err != nil {
				return nil, err
			}
			push(m)
		case 's': // SETITEM
			v, err := pop()
			if err != nil {
				return nil, err
			}
			k, err := pop()
			if err != nil {
				return nil, err
			}
			m, err := pop()
			if err != nil {
				return nil, err
			}
			dm, ok := m.(map[any]any)
			if !ok {
				return nil, errPickle
			}
			dm[k] = v
			push(dm)
		case 'u': // SETITEMS
			items, err := popMark()
			if err != nil {
				return nil, err
			}
			m, err := pop()
			if err != nil {
				return nil, err
			}
			dm, ok := m.(map[any]any)
			if !ok {
				return nil, errPickle
			}
			pairs, err := markPairs(items)
			if err != nil {
				return nil, err
			}
			for k, v := range pairs {
				dm[k] = v
			}
			push(dm)
		case 'p': // PUT (decimal memo index line)
			s, err := r.line()
			if err != nil {
				return nil, err
			}
			idx, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil || len(stack) == 0 {
				return nil, errPickle
			}
			r.memo[idx] = stack[len(stack)-1]
		case 'q': // BINPUT
			b, err := r.take(1)
			if err != nil {
				return nil, err
			}
			if len(stack) == 0 {
				return nil, errPickle
			}
			r.memo[int(b[0])] = stack[len(stack)-1]
		case 'r': // LONG_BINPUT
			b, err := r.take(4)
			if err != nil {
				return nil, err
			}
			if len(stack) == 0 {
				return nil, errPickle
			}
			r.memo[int(binary.LittleEndian.Uint32(b))] = stack[len(stack)-1]
		case '\x94': // MEMOIZE
			if len(stack) == 0 {
				return nil, errPickle
			}
			r.memo[len(r.memo)] = stack[len(stack)-1]
		case 'g': // GET
			s, err := r.line()
			if err != nil {
				return nil, err
			}
			idx, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil {
				return nil, errPickle
			}
			v, ok := r.memo[idx]
			if !ok {
				return nil, errPickle
			}
			push(v)
		case 'h': // BINGET
			b, err := r.take(1)
			if err != nil {
				return nil, err
			}
			v, ok := r.memo[int(b[0])]
			if !ok {
				return nil, errPickle
			}
			push(v)
		case 'j': // LONG_BINGET
			b, err := r.take(4)
			if err != nil {
				return nil, err
			}
			v, ok := r.memo[int(binary.LittleEndian.Uint32(b))]
			if !ok {
				return nil, errPickle
			}
			push(v)
		default:
			return nil, errPickle
		}
	}
}

func (r *pickleReader) take(n int) ([]byte, error) {
	if n < 0 || n > len(r.b)-r.pos {
		return nil, errPickle
	}
	b := r.b[r.pos : r.pos+n]
	r.pos += n
	return b, nil
}

func (r *pickleReader) line() (string, error) {
	i := r.pos
	for i < len(r.b) && r.b[i] != '\n' {
		i++
	}
	if i >= len(r.b) {
		return "", errPickle
	}
	s := string(r.b[r.pos:i])
	r.pos = i + 1
	return s, nil
}

func (r *pickleReader) bytesSized(nBytes int, signed bool) (string, error) {
	var n int
	switch nBytes {
	case 1:
		b, err := r.take(1)
		if err != nil {
			return "", err
		}
		n = int(b[0])
	case 4:
		b, err := r.take(4)
		if err != nil {
			return "", err
		}
		if signed {
			n = int(int32(binary.LittleEndian.Uint32(b)))
		} else {
			n = int(binary.LittleEndian.Uint32(b))
		}
	}
	b, err := r.take(n)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func longBytesToInt64(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	negative := b[len(b)-1]&0x80 != 0
	// Little-endian two's complement via big.Int.
	data := make([]byte, len(b))
	copy(data, b)
	if negative {
		// Convert to magnitude in a sign-extended buffer then negate.
		ext := make([]byte, len(b)+1)
		copy(ext, data)
		ext[len(b)] = 0xff
		v := new(big.Int).SetBytes(reverseBytes(ext))
		v.Sub(v, new(big.Int).Lsh(big.NewInt(1), uint(8*len(ext))))
		if v.IsInt64() {
			return v.Int64()
		}
		return 0
	}
	v := new(big.Int).SetBytes(reverseBytes(data))
	if !v.IsInt64() {
		return 0
	}
	return v.Int64()
}

func reverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[len(b)-1-i] = c
	}
	return out
}

func unescapePythonQuoted(s string) string {
	if len(s) < 2 {
		return s
	}
	q := s[0]
	if q != '\'' && q != '"' {
		return s
	}
	body := s[1:]
	if len(body) > 0 && body[len(body)-1] == q {
		body = body[:len(body)-1]
	}
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c != '\\' || i+1 >= len(body) {
			b.WriteByte(c)
			continue
		}
		i++
		switch body[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'x':
			if i+2 < len(body) {
				if v, err := strconv.ParseUint(body[i+1:i+3], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i += 2
					continue
				}
			}
			b.WriteByte('x')
		case 'u':
			if i+4 < len(body) {
				if v, err := strconv.ParseUint(body[i+1:i+5], 16, 32); err == nil {
					b.WriteRune(rune(v))
					i += 4
					continue
				}
			}
			b.WriteByte('u')
		default:
			b.WriteByte(body[i])
		}
	}
	return b.String()
}
