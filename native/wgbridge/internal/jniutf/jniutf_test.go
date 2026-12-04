package jniutf

import (
	"bytes"
	"testing"
)

func TestModified(t *testing.T) {
	cases := []struct {
		in   string
		want []byte
	}{
		{"plain ascii", []byte("plain ascii")},
		{"Café ü", []byte("Café ü")},
		{"a\x00b", []byte{'a', 0xC0, 0x80, 'b'}},
		// U+1F600 → surrogates D83D DE00
		{"\U0001F600", []byte{0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80}},
		{"x\xffy", []byte("x�y")},
	}
	for _, c := range cases {
		if got := []byte(Modified(c.in)); !bytes.Equal(got, c.want) {
			t.Errorf("Modified(%q) = % x, want % x", c.in, got, c.want)
		}
	}
	for _, b := range []byte(Modified("phone 📱 of Ana\x00")) {
		if b == 0 || b >= 0xF0 {
			t.Fatalf("byte %#x is not allowed in modified UTF-8", b)
		}
	}
}
