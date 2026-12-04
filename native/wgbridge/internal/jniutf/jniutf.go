// Package jniutf converts Go strings to JNI's "modified UTF-8" (what NewStringUTF accepts).
package jniutf

import "unicode/utf8"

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
