package trusttunnel

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func TestUDPUnrepresentableEndpoint(t *testing.T) {
	var wire bytes.Buffer
	conn := &clientPacketConn{httpConn: &httpConn{writer: &wire}}
	m := &udpMux{stream: conn.httpConn, flows: make(map[udpPair]*udpFlow)}
	defer m.close()
	flow := m.enqueue(udpPair{}, buf.As(nil))
	for _, ip := range []string{"::", "::1", "::ffff:ffff", "fe80::1%eth0"} {
		dst := M.Socksaddr{Addr: netip.MustParseAddr(ip), Port: 53}
		if err := conn.WritePacket(buf.As([]byte{1}), dst); err == nil {
			t.Fatalf("accepted destination %s", ip)
		}
		if _, err := newBoundPacketConn(conn, dst).Write([]byte{1}); err == nil {
			t.Fatalf("accepted bound destination %s", ip)
		}
		if err := flow.WritePacket(buf.As([]byte{1}), dst); err == nil {
			t.Fatalf("accepted reply source %s", ip)
		}
	}
	if wire.Len() != 0 {
		t.Fatal("invalid address reached the wire")
	}
	for _, ip := range []string{"0.0.0.1", "::ffff:192.0.2.1", "::1:0:0", "2001:db8::1"} {
		addr := M.Socksaddr{Addr: netip.MustParseAddr(ip), Port: 53}
		if err := ValidateUDPEndpoint(addr); err != nil {
			t.Fatal(err)
		}
		wireAddr := encodeEndpoint(addr)
		if got := decodeEndpoint(wireAddr[:]); got.Addr != addr.Addr.Unmap() || got.Port != addr.Port {
			t.Fatalf("decoded %s as %s", ip, got)
		}
	}
}
