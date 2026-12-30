package obfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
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
	body.WriteByte(0)                          // session_id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher_suites
	body.Write([]byte{0x01, 0x00})             // compression_methods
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

func TestCancelIdleFallback(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_ = listener.SetDeadline(time.Now().Add(2 * time.Second))
	conn, peer := net.Pipe()
	defer peer.Close()
	checker := &PrefixChecker{fallback: listener.Addr().String(), relaySem: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		checker.relayToFallback(ctx, conn, []byte("hello"))
	}()
	upstream, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	_ = upstream.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(upstream, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle relay still running after cancellation")
	}
}
