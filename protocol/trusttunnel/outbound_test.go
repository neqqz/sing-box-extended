package trusttunnel

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type udpDNSRouter struct {
	adapter.DNSRouter
	addresses []netip.Addr
}

func (r *udpDNSRouter) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return r.addresses, nil
}

func TestUDPResolveDestination(t *testing.T) {
	router := &udpDNSRouter{addresses: []netip.Addr{netip.IPv6Loopback()}}
	h := &Outbound{dnsRouter: router}
	domain := M.ParseSocksaddr("example.org:53")
	if got, err := h.resolveDestination(t.Context(), domain); err != nil || got != M.ParseSocksaddr("[::1]:53") {
		t.Fatalf("IPv6-only DNS result: %v, %v", got, err)
	}
	router.addresses = append(router.addresses, netip.MustParseAddr("192.0.2.1"))
	if got, err := h.resolveDestination(t.Context(), domain); err != nil || got != M.ParseSocksaddr("192.0.2.1:53") {
		t.Fatalf("fallback address %v, error %v", got, err)
	}
}

type pendingDNS struct {
	adapter.DNSRouter
	calls  atomic.Int32
	resume chan struct{}
}

func (r *pendingDNS) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.calls.Add(1)
	<-r.resume
	return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
}

type packetSink struct {
	N.NetPacketConn
	dst chan M.Socksaddr
}

func (s *packetSink) WritePacket(b *buf.Buffer, dst M.Socksaddr) error {
	b.Release()
	s.dst <- dst
	return nil
}

func TestConcurrentUDPResolution(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &pendingDNS{resume: make(chan struct{})}
		sink := &packetSink{dst: make(chan M.Socksaddr, 3)}
		c := &resolvingPacketConn{NetPacketConn: sink, outbound: &Outbound{dnsRouter: r}, ctx: t.Context()}
		send := func(port uint16) {
			if err := c.WritePacket(buf.As(nil), M.Socksaddr{Fqdn: "example.org", Port: port}); err != nil {
				t.Error(err)
			}
		}
		go send(53)
		go send(443)
		synctest.Wait()
		close(r.resume)
		synctest.Wait()
		if r.calls.Load() != 1 {
			t.Fatal("duplicate concurrent lookup")
		}
		a, b := <-sink.dst, <-sink.dst
		if a.Port > b.Port {
			a, b = b, a
		}
		if a != M.ParseSocksaddr("192.0.2.1:53") || b != M.ParseSocksaddr("192.0.2.1:443") {
			t.Fatal(a, b)
		}
		send(53)
		if r.calls.Load() != 2 {
			t.Fatal("retained result after lookup")
		}
	})
}
