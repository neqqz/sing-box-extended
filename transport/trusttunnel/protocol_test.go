package trusttunnel

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"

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
				httpConn:   httpConn{writer: pw, created: make(chan struct{})},
				paddingMin: tc.paddingMin,
				paddingMax: tc.paddingMax,
			}
			close(client.created)

			server := &serverPacketConn{
				httpConn: httpConn{body: pr, created: make(chan struct{})},
			}
			close(server.created)

			dest := M.ParseSocksaddr(tc.dest)
			payload := []byte("hello trusttunnel udp")
			writeErr := make(chan error, 1)
			go func() {
				b := buf.NewPacket()
				_, _ = b.Write(payload)
				writeErr <- client.WritePacket(b, dest)
				_ = pw.Close()
			}()

			// Verify wire format directly via serverPacketConn decoder.
			recv := buf.NewPacket()
			defer recv.Release()
			gotDest, err := server.ReadPacket(recv)
			if err != nil {
				t.Fatalf("server.ReadPacket: %v", err)
			}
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
		httpConn:   httpConn{writer: &wire, created: make(chan struct{})},
		paddingMin: 12,
		paddingMax: 12,
	}
	close(client.created)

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
