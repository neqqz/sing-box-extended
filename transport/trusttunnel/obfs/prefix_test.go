package obfs

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func buildTestClientHello(random [32]byte, keyShareEntries []byte) []byte {
	var ext bytes.Buffer
	// key_share extension (0x0033)
	var ksBody bytes.Buffer
	_ = binary.Write(&ksBody, binary.BigEndian, uint16(len(keyShareEntries)))
	ksBody.Write(keyShareEntries)
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0033))
	_ = binary.Write(&ext, binary.BigEndian, uint16(ksBody.Len()))
	ext.Write(ksBody.Bytes())

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // client_version TLS 1.2 legacy
	body.Write(random[:])
	body.WriteByte(0)                           // session_id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})  // cipher_suites
	body.Write([]byte{0x01, 0x00})              // compression_methods
	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	hsLen := body.Len()
	hs.Write([]byte{byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)})
	hs.Write(body.Bytes())
	return hs.Bytes()
}

func wrapTLSRecord(payload []byte) []byte {
	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(len(payload)))
	rec.Write(payload)
	return rec.Bytes()
}

func TestExtractKeyShareMatchesTCPAndQUIC(t *testing.T) {
	var random [32]byte
	random[0] = 0xaa
	wantKeyShare := append([]byte{0x00, 0x1d, 0x00, 0x04}, 0x11, 0x22, 0x33, 0x44)
	hs := buildTestClientHello(random, wantKeyShare)
	record := wrapTLSRecord(hs)

	tcpKS, ok := extractKeyShareData(record)
	if !ok || !bytes.Equal(tcpKS, wantKeyShare) {
		t.Fatalf("extractKeyShareData = (%x, %v), want (%x, true)", tcpKS, ok, wantKeyShare)
	}
	quicKS, ok := ExtractKeyShareFromHandshakeMessage(hs)
	if !ok || !bytes.Equal(quicKS, wantKeyShare) {
		t.Fatalf("ExtractKeyShareFromHandshakeMessage = (%x, %v), want (%x, true)", quicKS, ok, wantKeyShare)
	}
}

func TestReadFullClientHelloFragmented(t *testing.T) {
	var random [32]byte
	random[0] = 0xbb
	wantKeyShare := append([]byte{0x00, 0x1d, 0x00, 0x04}, 0xde, 0xad, 0xbe, 0xef)
	hs := buildTestClientHello(random, wantKeyShare)

	// Split ClientHello across two TLS handshake records.
	split := 17
	stream := append(wrapTLSRecord(hs[:split]), wrapTLSRecord(hs[split:])...)

	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go func() {
		_, _ = c.Write(stream)
	}()

	wire, logical, ok := readFullClientHello(s)
	if !ok {
		t.Fatal("expected fragmented ClientHello assembly to succeed")
	}
	if !bytes.Equal(wire, stream) {
		t.Fatal("wire bytes must preserve exact fragmented records for replay")
	}
	ks, ok := extractKeyShareData(logical)
	if !ok || !bytes.Equal(ks, wantKeyShare) {
		t.Fatalf("assembled key_share = (%x, %v), want (%x, true)", ks, ok, wantKeyShare)
	}
}

func TestPublicOnly(t *testing.T) {
	for _, blocked := range []string{
		"127.0.0.1:443",
		"10.0.0.1:443",
		"192.168.1.1:443",
		"169.254.169.254:443",
		"100.64.0.1:443",
		"192.0.0.1:443",
		"192.0.2.1:443",
		"198.18.0.1:443",
		"198.51.100.1:443",
		"203.0.113.1:443",
		"240.0.0.1:443",
		"0.0.0.1:443",
		"[::1]:443",
		"[fc00::1]:443",
		"[64:ff9b::127.0.0.1]:443",
		"[64:ff9b:1::1]:443",
		"[100::1]:443",
		"[2001:db8::1]:443",
	} {
		if err := publicOnly("tcp", blocked, nil); err == nil {
			t.Errorf("expected %s to be blocked", blocked)
		}
	}
	for _, allowed := range []string{"1.1.1.1:443", "[2606:4700:4700::1111]:443"} {
		if err := publicOnly("tcp", allowed, nil); err != nil {
			t.Errorf("expected %s to be allowed, got %v", allowed, err)
		}
	}
}

type noopPacketConn struct {
	net.PacketConn
	writes atomic.Int64
}

func (c *noopPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.writes.Add(1)
	return len(p), nil
}

func (c *noopPacketConn) Close() error { return nil }

func TestJitterPacketConnPerPeer(t *testing.T) {
	raw := &noopPacketConn{}
	if got := NewJitterPacketConn(raw, 0, 0, 5); got != raw {
		t.Fatal("maxMS <= 0 must return raw PacketConn untouched")
	}
	wrapped := NewJitterPacketConn(raw, 0, 1, 2).(*jitterPacketConn)
	defer wrapped.Close()
	peerA := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 1234}
	peerB := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 1234}

	if !wrapped.shouldJitter(peerA) || !wrapped.shouldJitter(peerA) {
		t.Fatal("expected first 2 packets for peerA to jitter")
	}
	if wrapped.shouldJitter(peerA) {
		t.Fatal("expected 3rd packet for peerA not to jitter")
	}
	// peerB must get its own independent budget.
	if !wrapped.shouldJitter(peerB) || !wrapped.shouldJitter(peerB) {
		t.Fatal("expected first 2 packets for peerB to jitter independently")
	}
	if wrapped.shouldJitter(peerB) {
		t.Fatal("expected 3rd packet for peerB not to jitter")
	}
}

func TestJitterPacketConnNoMassResetAndNonBlocking(t *testing.T) {
	raw := &noopPacketConn{}
	wrapped := NewJitterPacketConn(raw, 40, 40, 1).(*jitterPacketConn)
	defer wrapped.Close()

	active := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 1000}
	if !wrapped.shouldJitter(active) {
		t.Fatal("expected first packet for active peer to jitter")
	}
	// Fill peer table with fresh peers; active peer must NOT be evicted/reset.
	for i := 0; i < maxJitterPeers+10; i++ {
		spoof := &net.UDPAddr{IP: net.IPv4(10, byte(i>>16), byte(i>>8), byte(i)), Port: 2000}
		wrapped.shouldJitter(spoof)
	}
	if wrapped.shouldJitter(active) {
		t.Fatal("active peer must not be re-jittered after spoofed peer flood")
	}

	// WriteTo must return promptly (async delay) instead of blocking the caller.
	raw2 := &noopPacketConn{}
	wrapped2 := NewJitterPacketConn(raw2, 50, 50, 1).(*jitterPacketConn)
	defer wrapped2.Close()
	start := time.Now()
	n, err := wrapped2.WriteTo([]byte("hello"), active)
	if err != nil || n != 5 {
		t.Fatalf("WriteTo = (%d, %v), want (5, nil)", n, err)
	}
	if elapsed := time.Since(start); elapsed >= 30*time.Millisecond {
		t.Fatalf("WriteTo blocked for %v; expected async non-blocking dispatch", elapsed)
	}
	time.Sleep(80 * time.Millisecond)
	if got := raw2.writes.Load(); got != 1 {
		t.Fatalf("delayed WriteTo count = %d, want 1", got)
	}
}

type fixedAddrConn struct {
	net.Conn
	addr net.Addr
}

func (c *fixedAddrConn) RemoteAddr() net.Addr { return c.addr }

func TestPrefixCheckerAcquireRelayPerIP(t *testing.T) {
	c := &PrefixChecker{
		relaySem:  make(chan struct{}, maxFallbackRelays),
		relayByIP: make(map[netip.Addr]int),
	}
	c1, s1 := net.Pipe()
	defer c1.Close()
	defer s1.Close()
	conn := &fixedAddrConn{Conn: s1, addr: &net.TCPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 50000}}
	releases := make([]func(), 0, maxFallbackRelaysPerIP)
	for i := 0; i < maxFallbackRelaysPerIP; i++ {
		rel, ok := c.acquireRelay(conn)
		if !ok {
			t.Fatalf("acquireRelay failed at %d", i)
		}
		releases = append(releases, rel)
	}
	if _, ok := c.acquireRelay(conn); ok {
		t.Fatal("expected per-IP relay limit to reject extra slot")
	}
	// Different IP should still succeed.
	otherConn := &fixedAddrConn{Conn: s1, addr: &net.TCPAddr{IP: net.IPv4(203, 0, 113, 11), Port: 50001}}
	relOther, ok := c.acquireRelay(otherConn)
	if !ok {
		t.Fatal("expected another IP to acquire relay slot")
	}
	relOther()
	for _, rel := range releases {
		rel()
	}
}
