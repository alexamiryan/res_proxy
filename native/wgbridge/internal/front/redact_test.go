package front

import (
	"errors"
	"strings"
	"testing"
)

// LastError goes into the app's log: a hop failure must not name the site an app asked for.
func TestLastErrorHasNoSite(t *testing.T) {
	f := &Front{}
	f.fail("secret.example.com", errors.New("can't resolve secret.example.com, the DNS server isn't reachable"))
	msg, _, _ := f.LastError()
	if strings.Contains(msg, "secret") || !strings.Contains(msg, "‹site›") {
		t.Fatalf("last error: %q", msg)
	}
}
