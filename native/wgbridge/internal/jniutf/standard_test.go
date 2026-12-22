package jniutf

import "testing"

func TestStandard(t *testing.T) {
	for _, s := range []string{"", "plain", "Café ü 日本", "🇺🇸 US", "a\x00b", "퟿ end", "phone 📱 of Ana\x00"} {
		if got := Standard(Modified(s)); got != s {
			t.Errorf("round trip of %q gave %q", s, got)
		}
		if got := Standard(s); got != s {
			t.Errorf("standard UTF-8 %q changed to %q", s, got)
		}
	}
	// Half a surrogate pair, and cut-off input: replaced or kept, never out of bounds.
	if got := Standard("x\xED\xA0\xBDy"); got != "x�y" {
		t.Errorf("lone surrogate: %q", got)
	}
	for _, s := range []string{"\xED", "\xED\xA0", "\xC0", "\xED\xA0\xBD\xED"} {
		Standard(s)
	}
}
