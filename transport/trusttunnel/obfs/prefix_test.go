package obfs

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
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
		"198.18.0.1:443",
		"0.0.0.1:443",
		"[::1]:443",
		"[fc00::1]:443",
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

type noopPacketConn struct{ net.PacketConn }

func (noopPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

func TestJitterPacketConnPerPeer(t *testing.T) {
	raw := noopPacketConn{}
	if got := NewJitterPacketConn(raw, 0, 0, 5); got != raw {
		t.Fatal("maxMS <= 0 must return raw PacketConn untouched")
	}
	wrapped := NewJitterPacketConn(raw, 0, 1, 2).(*jitterPacketConn)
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
