package trusttunnel

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func TestAuthHelpers(t *testing.T) {
	header := buildAuth("alice", "s3cr3t:pass")
	creds, ok := parseAuth(header)
	if !ok {
		t.Fatal("expected parseAuth to succeed")
	}
	if _, ok := parseAuth("Bearer token"); ok {
		t.Fatal("expected non-Basic auth to fail")
	}
	if creds == "" {
		t.Fatal("expected non-empty base64 credentials")
	}
}

func TestValidatePadding(t *testing.T) {
	if err := ValidatePadding("udp_padding", 0, 0, MaxUDPPadding); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := ValidatePadding("udp_padding", 4, 32, MaxUDPPadding); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, tc := range [][2]int{{-1, 5}, {10, 5}, {0, MaxUDPPadding + 1}} {
		if err := ValidatePadding("udp_padding", tc[0], tc[1], MaxUDPPadding); err == nil {
			t.Errorf("expected error for [%d, %d]", tc[0], tc[1])
		}
	}
}

func TestIPPackingRoundTrip(t *testing.T) {
	for _, s := range []string{"1.2.3.4", "2001:db8::1", "127.0.0.1"} {
		addr := netip.MustParseAddr(s)
		got := parse16BytesIP(buildPaddingIP(addr))
		if got != addr {
			t.Fatalf("round-trip %s -> %s", addr, got)
		}
	}
}

func TestUDPPacketFramingSpec(t *testing.T) {
	for _, tc := range []struct {
		name       string
		dest       string
		paddingMin int
		paddingMax int
	}{
		{"ipv4-no-padding", "8.8.8.8:53", 0, 0},
		{"ipv4-with-padding", "1.1.1.1:443", 8, 24},
		{"ipv6-with-padding", "[2001:db8::1]:5353", 10, 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pr, pw := io.Pipe()
			client := &clientPacketConn{
				httpConn:   &httpConn{writer: pw},
				paddingMin: tc.paddingMin,
				paddingMax: tc.paddingMax,
			}

			dest := M.ParseSocksaddr(tc.dest)
			payload := []byte("hello trusttunnel udp")
			writeErr := make(chan error, 1)
			go func() {
				b := buf.NewPacket()
				_, _ = b.Write(payload)
				writeErr <- client.WritePacket(b, dest)
				_ = pw.Close()
			}()

			pair, recv, err := readDatagram(pr, new([requestHeader]byte), false)
			if err != nil {
				t.Fatal(err)
			}
			defer recv.Release()
			gotDest := pair.target
			if err := <-writeErr; err != nil {
				t.Fatalf("client.WritePacket: %v", err)
			}
			if gotDest != dest {
				t.Fatalf("dest = %v, want %v", gotDest, dest)
			}
			if !bytes.Equal(recv.Bytes(), payload) {
				t.Fatalf("payload = %q, want %q", recv.Bytes(), payload)
			}
		})
	}
}

func TestUDPPacketClientWireHeaderLayout(t *testing.T) {
	var wire bytes.Buffer
	client := &clientPacketConn{
		httpConn:   &httpConn{writer: &wire},
		paddingMin: 12,
		paddingMax: 12,
	}

	dest := M.ParseSocksaddr("9.9.9.9:53")
	payload := []byte("abc")
	b := buf.NewPacket()
	_, _ = b.Write(payload)
	if err := client.WritePacket(b, dest); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	raw := wire.Bytes()
	wantLen := 4 + 37 + 12 + len(payload)
	if len(raw) != wantLen {
		t.Fatalf("wire len = %d, want %d", len(raw), wantLen)
	}
	if got := binary.BigEndian.Uint32(raw[0:4]); got != uint32(37+12+len(payload)) {
		t.Fatalf("length field = %d, want %d", got, 37+12+len(payload))
	}
	if got := binary.BigEndian.Uint16(raw[38:40]); got != 53 {
		t.Fatalf("dst port = %d, want 53", got)
	}
	if raw[40] != 12 {
		t.Fatalf("app_len = %d, want 12", raw[40])
	}
	if !bytes.Equal(raw[41+12:], payload) {
		t.Fatalf("payload = %q, want %q", raw[41+12:], payload)
	}
}

func TestConcurrentCloseWaitsForCancel(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	conn := &httpConn{
		body: io.NopCloser(bytes.NewReader(nil)),
		done: new(sync.WaitGroup),
		cancelFn: func() {
			close(entered)
			<-release
		},
	}
	conn.done.Add(1)
	done := make(chan struct{})
	go func() {
		conn.done.Wait()
		close(done)
	}()
	go conn.Close()
	<-entered
	started := make(chan struct{})
	go func() {
		close(started)
		_ = conn.Close()
	}()
	<-started
	select {
	case <-done:
		t.Error("HTTP handler can return before cancellation finishes")
	case <-time.After(25 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not finish")
	}
}

func TestUDPShortBufferKeepsNextFrame(t *testing.T) {
	var wire bytes.Buffer
	h := &httpConn{writer: &wire}
	addr := M.ParseSocksaddr("192.0.2.1:53")
	for _, data := range []string{"too long", "ok", ""} {
		if err := h.writeDatagram(buf.As([]byte(data)), encodeEndpoint(addr), [18]byte{}, replyHeader, false); err != nil {
			t.Fatal(err)
		}
	}
	c := &clientPacketConn{httpConn: &httpConn{body: io.NopCloser(&wire)}}
	b := make([]byte, 2)
	if _, _, err := c.ReadFrom(b); err != io.ErrShortBuffer {
		t.Fatalf("short buffer: %v", err)
	}
	for _, want := range []string{"ok", ""} {
		n, source, err := c.ReadFrom(b)
		if err != nil || source.String() != addr.String() || string(b[:n]) != want {
			t.Fatalf("got %q from %v, %v", b[:n], source, err)
		}
	}
}

func BenchmarkUDPWrite(b *testing.B) {
	for _, tc := range []struct {
		name     string
		headroom int
	}{{"plain", 0}, {"headroom", 41}} {
		b.Run(tc.name, func(b *testing.B) {
			c := &clientPacketConn{httpConn: &httpConn{writer: io.Discard}}
			dst := M.ParseSocksaddr("192.0.2.1:53")
			packet := buf.With(make([]byte, tc.headroom+1200))
			b.ReportAllocs()
			for b.Loop() {
				packet.Resize(tc.headroom, 1200)
				if err := c.WritePacket(packet, dst); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkUDPBoundRead(b *testing.B) {
	var wire bytes.Buffer
	h := &httpConn{writer: &wire}
	addr := M.ParseSocksaddr("192.0.2.1:53")
	packet := make([]byte, 1200)
	if err := h.writeDatagram(buf.As(packet), encodeEndpoint(addr), [18]byte{}, replyHeader, false); err != nil {
		b.Fatal(err)
	}
	r := bytes.NewReader(wire.Bytes())
	conn := newBoundPacketConn(&clientPacketConn{httpConn: &httpConn{body: io.NopCloser(r), remoteAddr: addr}}, addr)
	b.ReportAllocs()
	for b.Loop() {
		r.Reset(wire.Bytes())
		if n, err := conn.Read(packet); err != nil || n != len(packet) {
			b.Fatal(n, err)
		}
	}
}

func BenchmarkUDPBoundWrite(b *testing.B) {
	addr := M.ParseSocksaddr("192.0.2.1:53")
	conn := newBoundPacketConn(&clientPacketConn{httpConn: &httpConn{writer: io.Discard, remoteAddr: addr}}, addr)
	packet := make([]byte, 1200)
	b.ReportAllocs()
	for b.Loop() {
		if n, err := conn.Write(packet); err != nil || n != len(packet) {
			b.Fatal(n, err)
		}
	}
}

func TestBoundUDPWrite(t *testing.T) {
	var wire bytes.Buffer
	dst := M.ParseSocksaddr("[2001:db8::1]:53")
	other := M.ParseSocksaddr("192.0.2.1:123")
	conn := &clientPacketConn{httpConn: &httpConn{writer: &wire, remoteAddr: dst}, paddingMin: 8, paddingMax: 8}
	bound := newBoundPacketConn(conn, dst)
	payload := []byte("hello")
	if n, err := bound.WriteTo(payload, other); n != 0 || err != net.ErrWriteToConnected {
		t.Fatalf("foreign WriteTo: %d, %v", n, err)
	}
	wrongPort := dst
	wrongPort.Port++
	if err := bound.WritePacket(buf.As(payload), wrongPort); err != net.ErrWriteToConnected || wire.Len() != 0 {
		t.Fatalf("foreign WritePacket: %v, wire length %d", err, wire.Len())
	}
	if _, err := bound.WriteTo(payload, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := bound.Write(payload); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		want := dst
		pair, packet, err := readDatagram(&wire, new([requestHeader]byte), false)
		if err != nil {
			t.Fatal(err)
		}
		defer packet.Release()
		if pair.target != want || !bytes.Equal(packet.Bytes(), payload) {
			t.Fatalf("got %q for %v, want %q for %v", packet.Bytes(), pair.target, payload, want)
		}
	}
	invalid := newBoundPacketConn(conn, M.ParseSocksaddr("example.org:53"))
	if _, err := invalid.Write(payload); err == nil || wire.Len() != 0 {
		t.Fatal("expected rejection of non-IP destination without a write")
	}
}
