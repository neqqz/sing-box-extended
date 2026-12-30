package trusttunnel

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Measure stream setup and teardown independently of TLS and network latency.
func BenchmarkTunnelStream(b *testing.B) {
	pool, err := NewMultiplexClient(b.Context(), ClientOptions{MaxConnections: 1})
	if err != nil {
		b.Fatal(err)
	}
	defer pool.Close()
	first, err := pool.acquire()
	if err != nil {
		b.Fatal(err)
	}
	first.release()
	first.roundTripper = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	b.ReportAllocs()
	for b.Loop() {
		conn, err := pool.Dial(b.Context(), "192.0.2.1:443")
		if err != nil {
			b.Fatal(err)
		}
		conn.Close()
	}
}

type closeHandler struct{}

func (closeHandler) NewConnection(_ context.Context, conn net.Conn, _ M.Metadata) error {
	return conn.Close()
}

func (closeHandler) NewPacketConnection(_ context.Context, conn N.PacketConn, _ M.Metadata) error {
	return conn.Close()
}

type discardResponse struct{}

func (discardResponse) Header() http.Header         { return nil }
func (discardResponse) WriteHeader(int)             {}
func (discardResponse) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkServerStream(b *testing.B) {
	s := NewService(ServiceOptions{Handler: closeHandler{}})
	defer s.Close()
	s.UpdateUsers(map[string]string{"user": "test"})
	req := (&http.Request{
		Method:     http.MethodConnect,
		Header:     http.Header{"Proxy-Authorization": {buildAuth("user", "test")}},
		Host:       "192.0.2.1:443",
		RemoteAddr: "192.0.2.2:1234",
		Body:       http.NoBody,
	}).WithContext(b.Context())
	b.ReportAllocs()
	for b.Loop() {
		s.ServeHTTP(discardResponse{}, req)
	}
}

func BenchmarkUDPFlowOpen(b *testing.B) {
	mux := &udpMux{flows: make(map[udpPair]*udpFlow)}
	defer mux.close()
	pair := udpPair{target: M.ParseSocksaddr("192.0.2.1:53")}
	b.ReportAllocs()
	for b.Loop() {
		flow := mux.enqueue(pair, buf.As(nil))
		flow.Close()
	}
}

func TestConcurrentStreamRequests(t *testing.T) {
	client, err := NewClient(t.Context(), ClientOptions{
		Server:   M.ParseSocksaddr("192.0.2.1:443"),
		Username: "alice", Password: "test", UserAgent: "none",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "192.0.2.1:443" || r.Header.Get("Proxy-Authorization") != buildAuth("alice", "test") || len(r.Header["User-Agent"]) != 1 || r.UserAgent() != "" {
			t.Error("unexpected CONNECT settings")
		}
		if (r.Host == HealthCheckMagicAddress) != (r.Body == nil) {
			t.Error("CONNECT body shared with health probe")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	var group sync.WaitGroup
	for _, host := range []string{"a.test:80", "b.test:443", "[2001:db8::1]:443"} {
		group.Go(func() {
			conn, err := client.Dial(t.Context(), host)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			if err := client.HealthCheck(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if client.count.Load() != 0 {
		t.Fatal("unreleased stream")
	}
}

func TestServiceUserUpdates(t *testing.T) {
	s := NewService(ServiceOptions{})
	defer s.Close()
	users := map[string]string{"alice": "old", "bob": "same"}
	s.UpdateUsers(users)
	alice, _ := parseAuth(buildAuth("alice", "old"))
	bob, _ := parseAuth(buildAuth("bob", "same"))
	first, second := new(httpConn), new(httpConn)
	if !s.trackConn(alice, "alice", first) || !s.trackConn(bob, "bob", second) {
		t.Fatal("credentials not registered")
	}
	users["alice"] = "new"
	s.UpdateUsers(users)
	if !first.closed.Load() || second.closed.Load() || s.trackConn(alice, "alice", new(httpConn)) {
		t.Fatal("credential update failed to isolate changed user")
	}
	s.Close()
	s.UpdateUsers(users)
	if !second.closed.Load() || s.trackConn(bob, "bob", new(httpConn)) {
		t.Fatal("closed service retained or accepted a stream")
	}
}

type writingHandler struct {
	closeHandler
	called bool
}

func (h *writingHandler) NewConnection(_ context.Context, conn net.Conn, _ M.Metadata) error {
	h.called = true
	_, err := conn.Write([]byte("hello"))
	return err
}

type stalledResponse struct {
	discardResponse
	cancel      context.CancelFunc
	interrupted chan struct{}
}

func (w stalledResponse) Write([]byte) (int, error) {
	w.cancel()
	<-w.interrupted
	return 0, net.ErrClosed
}

func (w stalledResponse) SetWriteDeadline(time.Time) error {
	close(w.interrupted)
	return nil
}

type stalledFlushResponse struct{ stalledResponse }

func (w stalledFlushResponse) Flush() {
	w.cancel()
	<-w.interrupted
}

func TestTCPRequestCancellation(t *testing.T) {
	for _, stage := range []string{"flush", "write"} {
		t.Run(stage, func(t *testing.T) {
			handler := new(writingHandler)
			s := NewService(ServiceOptions{Handler: handler})
			defer s.Close()
			s.UpdateUsers(map[string]string{"user": "test"})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := (&http.Request{
				Method:     http.MethodConnect,
				Header:     http.Header{"Proxy-Authorization": {buildAuth("user", "test")}},
				Host:       "192.0.2.1:443",
				RemoteAddr: "192.0.2.2:1234",
				Body:       http.NoBody,
			}).WithContext(ctx)
			w := stalledResponse{cancel: cancel, interrupted: make(chan struct{})}
			var writer http.ResponseWriter = w
			if stage == "flush" {
				writer = stalledFlushResponse{w}
			}
			done := make(chan struct{})
			go func() {
				s.ServeHTTP(writer, req)
				close(done)
			}()
			select {
			case <-done:
				if ctx.Err() == nil || handler.called != (stage == "write") {
					t.Fatalf("unexpected handler dispatch during %s cancellation", stage)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("request cancellation did not interrupt %s", stage)
			}
		})
	}
}

type failedFlushResponse struct{ discardResponse }

func (failedFlushResponse) Flush()            {}
func (failedFlushResponse) FlushError() error { return io.ErrClosedPipe }

func TestStreamFlushError(t *testing.T) {
	w := failedFlushResponse{}
	conn := httpConn{writer: w}
	if n, err := conn.writeFlush([]byte("hello")); n != 5 || err != io.ErrClosedPipe {
		t.Fatalf("write returned (%d, %v)", n, err)
	}

	handler := new(writingHandler)
	s := NewService(ServiceOptions{Handler: handler})
	defer s.Close()
	s.UpdateUsers(map[string]string{"user": "test"})
	req := &http.Request{
		Method: http.MethodConnect,
		Header: http.Header{"Proxy-Authorization": {buildAuth("user", "test")}},
		Host:   "192.0.2.1:443",
		Body:   http.NoBody,
	}
	s.ServeHTTP(w, req)
	if handler.called {
		t.Fatal("dispatched TCP handler after CONNECT flush failed")
	}
}

type idleResponse struct {
	discardResponse
	t *testing.T
}

func (w idleResponse) SetWriteDeadline(time.Time) error {
	w.t.Error("setting a deadline on an idle HTTP/2 stream resets the response")
	return nil
}

func TestServerCloseWrite(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	conn := &tcpConn{&httpConn{writer: idleResponse{t: t}, body: r}}
	defer conn.Close()
	done := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		done <- err
	}()
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != io.ErrClosedPipe && err != net.ErrClosed {
			t.Fatalf("read returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server still waiting for the client to finish sending")
	}
}

func BenchmarkUDPClientStream(b *testing.B) {
	c, err := NewClient(b.Context(), ClientOptions{})
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	c.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get(udpFamilyHeader) != "offer-v1" {
			b.Fatal("missing family negotiation")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	b.ReportAllocs()
	for b.Loop() {
		conn, err := c.ListenPacket(b.Context())
		if err != nil {
			b.Fatal(err)
		}
		conn.Close()
	}
}
