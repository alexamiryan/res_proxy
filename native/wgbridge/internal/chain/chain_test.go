package chain

import (
	"net/netip"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

func TestParseWgQuick(t *testing.T) {
	conf := "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.2.0.2/32, fd00::2/128\nDNS = 10.2.0.1\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = 1.2.3.4:51820\n"
	c, err := ParseWgQuick(conf)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.addresses) != 2 || c.dns[0].String() != "10.2.0.1" || c.peers[0].port != 51820 || c.peers[0].keepalive != 25 {
		t.Fatalf("%+v", c)
	}
	u, err := c.uapi()
	if err != nil || !strings.Contains(u, "endpoint=1.2.3.4:51820") || !strings.Contains(u, "allowed_ip=0.0.0.0/0") {
		t.Fatalf("uapi %q %v", u, err)
	}
	if _, err := ParseWgQuick("[Interface]\nPrivateKey = short\n"); err == nil {
		t.Fatal("want error")
	}
}

func TestTuneNetstack(t *testing.T) {
	_, n, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	if NetstackStack(n) == nil {
		t.Fatal("wireguard-go's netstack.Net no longer has the stack field: buffer limits would be skipped")
	}
	old := NetstackLimits
	defer func() { NetstackLimits = old }()
	NetstackLimits.Send, NetstackLimits.Recv = 256<<10, 512<<10
	if !TuneNetstack(n) {
		t.Fatal("limits not applied")
	}
	var o tcpip.TCPSendBufferSizeRangeOption
	if err := NetstackStack(n).TransportProtocolOption(tcp.ProtocolNumber, &o); err != nil || o.Max != 256<<10 {
		t.Fatalf("send buffer max %d (%v)", o.Max, err)
	}
}
