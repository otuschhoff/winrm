package main

import (
	"fmt"
	"io"
	"strings"
)

func parseEscapeChar(spec string) (byte, bool, error) {
	if spec == "" || strings.EqualFold(spec, "none") {
		return 0, false, nil
	}
	if len(spec) == 1 {
		return spec[0], true, nil
	}
	if len(spec) == 2 && spec[0] == '^' {
		ch := spec[1]
		if ch >= 'a' && ch <= 'z' {
			ch -= 'a' - 'A'
		}
		if ch >= '@' && ch <= '_' {
			return ch - '@', true, nil
		}
	}
	return 0, false, fmt.Errorf("invalid escape character %q (use a single character, ^X, or none)", spec)
}

const (
	escapeReadBufSize   = 256
	escapePendingMaxCap = 4096
)

type escapeFilterReader struct {
	src          io.Reader
	esc          byte
	stderr       io.Writer
	onDisconnect func()
	atLineStart  bool
	sawEscape    bool
	pending      []byte
	raw          [escapeReadBufSize]byte
}

func newEscapeFilter(src io.Reader, esc byte, stderr io.Writer, onDisconnect func()) io.Reader {
	return &escapeFilterReader{
		src:          src,
		esc:          esc,
		stderr:       stderr,
		onDisconnect: onDisconnect,
		atLineStart:  true,
		pending:      make([]byte, 0, escapeReadBufSize),
	}
}

func (f *escapeFilterReader) drainPending(p []byte) int {
	n := copy(p, f.pending)
	remaining := len(f.pending) - n
	if remaining == 0 {
		if cap(f.pending) > escapePendingMaxCap {
			f.pending = make([]byte, 0, len(f.raw))
		} else {
			f.pending = f.pending[:0]
		}
		return n
	}
	copy(f.pending, f.pending[n:])
	f.pending = f.pending[:remaining]
	return n
}

func (f *escapeFilterReader) Read(p []byte) (int, error) {
	for {
		if len(f.pending) > 0 {
			return f.drainPending(p), nil
		}
		n, err := f.src.Read(f.raw[:])
		if n > 0 && f.processBytes(f.raw[:n]) {
			return f.drainPending(p), io.EOF
		}
		if len(f.pending) > 0 {
			return f.drainPending(p), err
		}
		if err != nil {
			if f.sawEscape {
				f.sawEscape = false
				f.pending = append(f.pending, f.esc)
				return f.drainPending(p), err
			}
			return 0, err
		}
	}
}

func (f *escapeFilterReader) processBytes(data []byte) bool {
	for _, b := range data {
		if f.sawEscape {
			f.sawEscape = false
			if f.handleEscapeSequence(b) {
				return true
			}
			continue
		}
		if f.atLineStart && b == f.esc {
			f.sawEscape = true
			continue
		}
		f.pending = append(f.pending, b)
		f.atLineStart = b == '\n' || b == '\r'
	}
	return false
}

func (f *escapeFilterReader) handleEscapeSequence(b byte) bool {
	switch b {
	case '.':
		if f.onDisconnect != nil {
			f.onDisconnect()
		}
		return true
	case '?':
		if f.stderr != nil {
			_, _ = fmt.Fprintf(f.stderr,
				"Supported escape sequences:\n %c.  - terminate session\n %c?  - this message\n %c%c  - send the escape character by typing it twice\n(Note that escapes are only recognized immediately after newline.)\n",
				f.esc, f.esc, f.esc, f.esc)
		}
		f.atLineStart = true
		return false
	case f.esc:
		f.pending = append(f.pending, f.esc)
		f.atLineStart = false
		return false
	default:
		f.pending = append(f.pending, f.esc, b)
		f.atLineStart = b == '\n' || b == '\r'
		return false
	}
}
