// Package jniutf converts Go strings to JNI's "modified UTF-8" (what NewStringUTF accepts).
package jniutf

import (
	"strings"
	"unicode/utf8"
)

// Modified returns s in modified UTF-8: NUL as C0 80, characters outside the BMP (emoji) as two 3-byte surrogates,
// invalid bytes as U+FFFD. NewStringUTF with standard UTF-8 for those aborts the process under CheckJNI (debuggable
// builds), e.g. a tailnet peer named with an emoji.
func Modified(s string) string {
	clean := true
	for i := 0; i < len(s); i++ {
		if b := s[i]; b == 0 || b >= 0xF0 {
			clean = false
			break
		}
	}
	if clean && utf8.ValidString(s) {
		return s
	}
	out := make([]byte, 0, len(s)+8)
	for _, r := range s { // invalid bytes come out as utf8.RuneError (U+FFFD)
		switch {
		case r == 0:
			out = append(out, 0xC0, 0x80)
		case r > 0xFFFF:
			r -= 0x10000
			out = appendSurrogate(out, 0xD800+(r>>10))
			out = appendSurrogate(out, 0xDC00+(r&0x3FF))
		default:
			out = utf8.AppendRune(out, r)
		}
	}
	return string(out)
}

func appendSurrogate(b []byte, r rune) []byte {
	return append(b, byte(0xE0|(r>>12)), byte(0x80|((r>>6)&0x3F)), byte(0x80|(r&0x3F)))
}

// Standard is Modified's reverse: what GetStringUTFChars returned, as UTF-8 (surrogate pairs joined, C0 80 = NUL).
func Standard(s string) string {
	if strings.IndexByte(s, 0xC0) < 0 && strings.IndexByte(s, 0xED) < 0 {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] == 0xC0 && i+1 < len(s) && s[i+1] == 0x80 {
			out = append(out, 0)
			i += 2
			continue
		}
		if hi, ok := surrogate(s, i); ok {
			if lo, ok := surrogate(s, i+3); ok && hi < 0xDC00 && lo >= 0xDC00 {
				out = utf8.AppendRune(out, 0x10000+(hi-0xD800)<<10+(lo-0xDC00))
				i += 6
				continue
			}
			out = utf8.AppendRune(out, utf8.RuneError)
			i += 3
			continue
		}
		out = append(out, s[i])
		i++
	}
	return string(out)
}

// surrogate decodes the 3-byte form of a UTF-16 surrogate at s[i:].
func surrogate(s string, i int) (rune, bool) {
	if i+2 >= len(s) || s[i] != 0xED || s[i+1] < 0xA0 || s[i+1] > 0xBF || s[i+2]&0xC0 != 0x80 {
		return 0, false
	}
	return 0xD000 | rune(s[i+1]&0x3F)<<6 | rune(s[i+2]&0x3F), true
}
