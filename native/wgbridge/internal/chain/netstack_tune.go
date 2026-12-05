package chain

import (
	"reflect"
	"unsafe"

	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// NetstackLimits: TCP buffer caps for the WireGuard chain's netstack (0 = gVisor's defaults: up to 4 MB per
// connection and direction, auto-tuned). The iOS extension sets them: during a big upload every connection's send
// buffer filled to the maximum and iOS killed the extension at ~50 MB.
var NetstackLimits struct{ Send, Recv int }

// NetstackStack reaches the gVisor stack inside wireguard-go's netstack.Net, which doesn't export it. The field is
// looked up by name, so a wireguard-go update that renames it turns this into a no-op (and the test fails).
func NetstackStack(n *netstack.Net) *stack.Stack {
	f, ok := reflect.TypeOf(netstack.Net{}).FieldByName("stack")
	if !ok || f.Type != reflect.TypeOf((*stack.Stack)(nil)) {
		return nil
	}
	return *(**stack.Stack)(unsafe.Add(unsafe.Pointer(n), f.Offset))
}

// TuneNetstack applies NetstackLimits; it reports whether they were applied.
func TuneNetstack(n *netstack.Net) bool {
	if NetstackLimits.Send == 0 && NetstackLimits.Recv == 0 {
		return false
	}
	s := NetstackStack(n)
	if s == nil {
		return false
	}
	ok := true
	if v := NetstackLimits.Send; v > 0 {
		o := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: min(64<<10, v), Max: v}
		ok = s.SetTransportProtocolOption(tcp.ProtocolNumber, &o) == nil && ok
	}
	if v := NetstackLimits.Recv; v > 0 {
		o := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: min(128<<10, v), Max: v}
		ok = s.SetTransportProtocolOption(tcp.ProtocolNumber, &o) == nil && ok
	}
	return ok
}
