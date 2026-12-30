package trusttunnel

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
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
