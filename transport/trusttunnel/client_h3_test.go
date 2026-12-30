package trusttunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
)

func TestResetInterruptsBlockedUpload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool, err := NewMultiplexClient(t.Context(), ClientOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		client, err := pool.acquireContext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		client.roundTripper = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		})
		conn, err := client.Dial(t.Context(), "example.org:443")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		done := make(chan error, 1)
		go func() {
			_, err := conn.Write([]byte("blocked"))
			done <- err
		}()
		synctest.Wait()
		pool.Reset()
		select {
		case err := <-done:
			if !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("write after reset = %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("reset left an upload blocked")
		}
	})
}

func TestH3StreamResetKeepsSession(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if errors.Is(err, os.ErrPermission) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	server := &http3.Server{
		TLSConfig: &tls.Config{Certificates: cert.TLS.Certificates, NextProtos: []string{"h3"}},
		Handler:   http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }),
	}
	defer server.Close()
	go server.Serve(socket)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var dials atomic.Int32
	transport := &h3Transport{dial: func() (*quic.Conn, error) {
		dials.Add(1)
		conn, err := quic.DialAddr(ctx, socket.LocalAddr().String(), &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"h3"}}, nil)
		if err == nil {
			context.AfterFunc(ctx, func() { _ = conn.CloseWithError(0, "") })
		}
		return conn, err
	}}
	for range 3 {
		req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://example.org", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = transport.RoundTrip(req)
		var streamErr *quic.StreamError
		if !errors.As(err, &streamErr) {
			t.Fatalf("expected stream reset, got %v", err)
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("opened %d sessions after stream resets", got)
	}
}
