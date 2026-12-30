package trusttunnel

import (
	"bytes"
	"io"
	"net"
	"net/http"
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

func TestUDPFamilyFlag(t *testing.T) {
	var wire bytes.Buffer
	c := &clientPacketConn{httpConn: &httpConn{writer: &wire, udpIPv6: true}}
	for _, target := range []string{"[::1]:53", "0.0.0.1:53", "[2001:db8::1]:53"} {
		dst := M.ParseSocksaddr(target)
		if err := c.WritePacket(buf.As([]byte{1}), dst); err != nil {
			t.Fatal(err)
		}
		raw := wire.Bytes()
		if (raw[0]&0x80 != 0) != (target == "[::1]:53") {
			t.Fatalf("bad flag for %s", target)
		}
		if target == "[::1]:53" {
			if _, _, err := readDatagram(bytes.NewReader(raw), new([requestHeader]byte), false); err == nil {
				t.Fatal("accepted flag without negotiation")
			}
		}
		pair, p, err := readDatagram(&wire, new([requestHeader]byte), true)
		if err != nil {
			t.Fatal(err)
		}
		p.Release()
		if pair.target != dst {
			t.Fatalf("got %v, want %v", pair.target, dst)
		}
	}
}

func TestUDPFamilyRequiresConfirmation(t *testing.T) {
	pool, err := NewMultiplexClient(t.Context(), ClientOptions{MaxConnections: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	c, err := pool.acquire()
	if err != nil {
		t.Fatal(err)
	}
	c.release()
	for _, response := range []string{"", "offer-v1", "accept-v2", "accept-v1"} {
		c.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get(udpFamilyHeader) != "offer-v1" {
				t.Fatal("missing offer")
			}
			header := make(http.Header)
			if response != "" {
				header.Set(udpFamilyHeader, response)
			}
			return &http.Response{StatusCode: http.StatusOK, Header: header, Body: http.NoBody}, nil
		})
		conn, err := pool.DialPacket(t.Context(), M.ParseSocksaddr("[::1]:53"))
		if conn != nil {
			conn.Close()
		}
		if (err == nil) != (response == "accept-v1") {
			t.Fatalf("confirmation %q: %v", response, err)
		}
		if c.count.Load() != 0 || c.headers.Get(udpFamilyHeader) != "" {
			t.Fatal("leaked UDP stream or header")
		}
	}
}

func TestUDPWriteToRejectsInvalidAddress(t *testing.T) {
	var wire bytes.Buffer
	c := &clientPacketConn{httpConn: &httpConn{writer: &wire, udpIPv6: true}}
	for _, dst := range []*net.UDPAddr{
		{IP: net.ParseIP("fe80::1"), Zone: "eth0", Port: 53},
		{IP: net.IPv4(192, 0, 2, 1), Port: -1},
		{IP: net.IPv4(192, 0, 2, 1), Port: 0},
		{IP: net.IPv4(192, 0, 2, 1), Port: 65536},
		{IP: net.IPv4(192, 0, 2, 1), Port: 65537},
	} {
		if n, err := c.WriteTo([]byte("test"), dst); err == nil || n != 0 || wire.Len() != 0 {
			t.Fatalf("invalid destination %v: n=%d err=%v", dst, n, err)
		}
	}
	for _, port := range []int{1, 65535} {
		addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: port}
		dst, err := UDPDestination(addr)
		if err != nil || dst.Port != uint16(port) || !dst.Addr.Is4() {
			t.Fatalf("%v: got %v, %v", addr, dst, err)
		}
	}
}

func TestBoundUDPFiltersReplies(t *testing.T) {
	for _, tc := range []struct {
		peer, other string
		extended    bool
	}{
		{"[::1]:53", "0.0.0.1:53", true},
		{"0.0.0.1:53", "[::1]:53", true},
		{"[::ffff:192.0.2.1]:53", "192.0.2.2:53", false},
	} {
		t.Run(tc.peer, func(t *testing.T) {
			peer := M.ParseSocksaddr(tc.peer)
			other := M.ParseSocksaddr(tc.other)
			wrongPort := peer
			wrongPort.Port++
			var wire bytes.Buffer
			stream := &httpConn{writer: &wire, body: io.NopCloser(&wire), remoteAddr: peer, udpIPv6: tc.extended}
			send := func(src M.Socksaddr, data string) {
				t.Helper()
				if err := stream.writeDatagram(buf.As([]byte(data)), encodeEndpoint(src), [18]byte{}, replyHeader, needsIPv6Flag(src)); err != nil {
					t.Fatal(err)
				}
			}
			c := &clientPacketConn{httpConn: stream}
			send(other, "any")
			b := make([]byte, 3)
			if _, src, err := c.ReadFrom(b); err != nil || src.String() != other.String() {
				t.Fatalf("unbound source %v: %v", src, err)
			}
			bound := newBoundPacketConn(c, peer)
			for range 3 {
				send(other, "too large")
				send(wrongPort, "bad")
				send(peer, "yes")
			}
			if n, err := bound.Read(b); err != nil || string(b[:n]) != "yes" {
				t.Fatalf("Read %q: %v", b[:n], err)
			}
			if n, src, err := bound.ReadFrom(b); err != nil || src.String() != peer.Unwrap().String() || string(b[:n]) != "yes" {
				t.Fatalf("ReadFrom %v: %v", src, err)
			}
			packet := buf.With(b)
			if src, err := bound.ReadPacket(packet); err != nil || src != peer.Unwrap() || string(packet.Bytes()) != "yes" || wire.Len() != 0 {
				t.Fatalf("ReadPacket %v: %v", src, err)
			}
		})
	}
}

func TestUDPRequestLimits(t *testing.T) {
	var wire bytes.Buffer
	c := &clientPacketConn{httpConn: &httpConn{writer: &wire}}
	dst := M.ParseSocksaddr("192.0.2.1:0")
	if err := c.WritePacket(buf.As(nil), dst); err == nil || wire.Len() != 0 {
		t.Fatal("accepted port zero")
	}
	dst.Port = 53
	data := make([]byte, 65435)
	for _, padding := range []int{0, 8, 255} {
		c.paddingMin, c.paddingMax = padding, 255
		limit := 65434 - 2*padding
		if n, err := c.WriteTo(data[:limit+1], dst); err == nil || n != 0 || wire.Len() != 0 {
			t.Fatalf("oversized request with padding %d: %d, %v", padding, n, err)
		}
		if n, err := c.WriteTo(data[:limit], dst); err != nil || n != limit {
			t.Fatalf("boundary request with padding %d: %d, %v", padding, n, err)
		}
		if wire.Len() != 41+padding+limit || int(wire.Bytes()[40]) != padding {
			t.Fatalf("unexpected framing at padding %d", padding)
		}
		wire.Reset()
	}
}
