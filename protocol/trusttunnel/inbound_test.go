package trusttunnel

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/trusttunnel/obfs"
)

func TestCheckSNICaseInsensitive(t *testing.T) {
	allowed := []string{"Example.COM", "api.test.org"}
	if !checkSNI(allowed, "example.com") {
		t.Fatal("expected case-insensitive match")
	}
	if !checkSNI(allowed, "API.TEST.ORG") {
		t.Fatal("expected case-insensitive match")
	}
	if checkSNI(allowed, "evil.example.com") {
		t.Fatal("expected mismatch for different host")
	}
	if !checkSNI(nil, "anything.example") {
		t.Fatal("expected empty allowed list to allow all")
	}
}

func TestNewInboundRejectsInvalidPrefixLen(t *testing.T) {
	for _, badLen := range []int{-1, 33} {
		_, err := NewInbound(context.Background(), nil, nil, "tt-in", option.TrustTunnelInboundOptions{
			InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
				TLS: &option.InboundTLSOptions{Enabled: true},
			},
			ClientRandomPrefixLen: badLen,
		})
		if err == nil {
			t.Fatalf("expected error for client_random_prefix_len=%d", badLen)
		}
	}
}

type singleListener struct {
	net.Listener
	conn net.Conn
}

func (l *singleListener) Accept() (net.Conn, error) {
	if l.conn == nil {
		return nil, net.ErrClosed
	}
	conn := l.conn
	l.conn = nil
	return conn, nil
}

func TestCloseDuringClientHello(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	in, err := NewInbound(t.Context(), nil, logger, "test", option.TrustTunnelInboundOptions{
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{TLS: &option.InboundTLSOptions{Enabled: true}},
		ClientRandomPrefixSecret:   []string{"00112233445566778899aabbccddeeff"},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := in.(*Inbound)
	server, peer := net.Pipe()
	defer peer.Close()
	defer server.Close()
	checker := obfs.NewPrefixChecker(server.LocalAddr(), h.randomReloader, 8, "", 0, h.replayCache, logger)
	h.acceptLoop(t.Context(), &singleListener{conn: server}, checker)
	// net.Pipe completes the write only once the checker has begun reading.
	_ = peer.SetDeadline(time.Now().Add(time.Second))
	if _, err := peer.Write([]byte{0x16}); err != nil {
		t.Fatal(err)
	}
	_ = h.Close()
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("socket after shutdown: %v", err)
	}
}
