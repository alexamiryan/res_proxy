package chain

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
)

// targetFailure reports whether err is the target's own answer, not a broken hop: the connection was refused or reset
// by the far end, a router said the host is unreachable, or the name doesn't exist. Those prove the path works. A
// timeout doesn't (a dead VPN or exit node looks the same), so it stays a hop failure.
func targetFailure(err error) bool {
	if err == nil {
		return false
	}
	var hop *hopError
	if errors.As(err, &hop) {
		return false
	}
	var dns *net.DNSError
	if errors.As(err, &dns) && dns.IsNotFound {
		return true
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	// gVisor (the WireGuard and tailnet netstacks) reports these as plain text inside a *net.OpError.
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		switch op.Err.Error() {
		case "connection was refused", "connection reset by peer", "no route to host":
			return true
		}
	}
	return false
}

// ValidTargetHost: a host a SOCKS5 client may ask for. Bytes ≤ 0x20 and 0x7f would end up raw in an HTTP proxy's
// CONNECT line (header injection) or a DNS query.
func ValidTargetHost(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	for i := 0; i < len(host); i++ {
		if b := host[i]; b <= 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

// ParseSpec decodes a chain request ({hops, dns, …}). The hops key must be there ([] = direct): a request that lost or
// misnamed it must not turn into a direct chain.
func ParseSpec(raw []byte) (Spec, error) {
	var a struct {
		Hops *[]Hop   `json:"hops"`
		DNS  []string `json:"dns"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return Spec{}, err
	}
	if a.Hops == nil {
		return Spec{}, errors.New("chain without hops (send \"hops\": [] for a direct chain)")
	}
	return Spec{Hops: *a.Hops, DNS: a.DNS}, nil
}

// asTarget turns a target failure into a RefusedError (reply 4 / not counted against the chain).
func asTarget(target string, err error) error {
	if err == nil || !targetFailure(err) {
		return err
	}
	var re *RefusedError
	if errors.As(err, &re) {
		return err
	}
	msg := err.Error()
	if !strings.Contains(msg, target) {
		msg = fmt.Sprintf("%s: %s", target, msg)
	}
	return &RefusedError{Msg: msg}
}
