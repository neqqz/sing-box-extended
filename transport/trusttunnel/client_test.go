package trusttunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"golang.org/x/net/http2"
)

func TestHTTP2IdleTimeout(t *testing.T) {
	for _, timeout := range []time.Duration{0, 10 * time.Second} {
		client, err := NewClient(t.Context(), ClientOptions{IdleTimeout: timeout})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if got := client.roundTripper.(*http2.Transport).IdleConnTimeout; got != timeout {
			t.Errorf("IdleConnTimeout = %s, want %s", got, timeout)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestDialCancellation(t *testing.T) {
	c, err := NewClient(t.Context(), ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		cancel()
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	if _, err := c.Dial(ctx, "example.com:443"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Dial: %v", err)
	}
	if c.count.Load() != 0 || c.ctx.Err() != nil {
		t.Fatal("canceled dial leaked a stream or closed the session")
	}

	var stream context.Context
	c.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		stream = r.Context()
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	ctx, stop := context.WithCancel(t.Context())
	conn, err := c.Dial(ctx, "example.com:443")
	stop()
	if err != nil {
		t.Fatal(err)
	}
	if stream.Err() != nil {
		t.Fatal("dial cancellation closed an established tunnel")
	}
	_ = conn.Close()
	_ = conn.Close()
	if stream.Err() == nil || c.count.Load() != 0 {
		t.Fatal("stream was not released exactly once")
	}
}

func TestManualHealthCheckCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, err := NewClient(t.Context(), ClientOptions{HealthCheck: true})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		var calls int
		client.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			_ = client.Close()
			synctest.Wait()
			if r.Context().Err() == nil {
				t.Error("session close did not cancel manual probe")
			}
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		})
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		for _, ctx := range []context.Context{canceled, t.Context(), t.Context()} {
			if err := client.HealthCheck(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("HealthCheck = %v, want cancellation", err)
			}
		}
		if calls != 1 || client.lastRead.Load() != 0 {
			t.Fatalf("probe calls = %d, last read = %d", calls, client.lastRead.Load())
		}
	})
}

func TestHealthCheckOnlyWhenIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := NewClient(t.Context(), ClientOptions{HealthCheck: true})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		var checks atomic.Int32
		c.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Host == HealthCheckMagicAddress {
				checks.Add(1)
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("abcd"))}, nil
		})
		conn, err := c.Dial(t.Context(), "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		for range 4 {
			time.Sleep(4 * time.Second)
			if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
		}
		if n := checks.Load(); n != 0 {
			t.Fatalf("%d checks during download", n)
		}
		time.Sleep(9 * time.Second)
		synctest.Wait()
		if n := checks.Load(); n != 1 {
			t.Fatalf("%d checks after becoming idle", n)
		}
	})
}

func TestHealthCheckPauseAndResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := pause.WithDefaultManager(t.Context())
		manager := service.FromContext[pause.Manager](ctx)
		c, err := NewClient(ctx, ClientOptions{HealthCheck: true})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		var checks atomic.Int32
		c.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Host == HealthCheckMagicAddress && checks.Add(1) == 1 {
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		})
		expect := func(after time.Duration, want int32) {
			t.Helper()
			time.Sleep(after)
			synctest.Wait()
			if got := checks.Load(); got != want || c.ctx.Err() != nil {
				t.Fatalf("checks = %d, want %d, session error = %v", got, want, c.ctx.Err())
			}
		}

		conn, err := c.Dial(ctx, "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		expect(9*time.Second, 1) // First probe is in flight.
		manager.DevicePause()
		expect(10*time.Minute, 1)
		manager.NetworkPause()
		manager.DeviceWake()
		expect(time.Minute, 1)
		manager.NetworkWake()
		expect(4*time.Second, 1)
		expect(5*time.Second, 2)
		conn.Close()
		expect(10*time.Minute, 2)

		packet, err := c.ListenPacket(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer packet.Close()
		expect(9*time.Second, 3)
	})
}

func (c *MultiplexClient) acquire() (*Client, error) {
	return c.acquireContext(c.ctx)
}

func TestPoolResetDuringConnect(t *testing.T) {
	pool, err := NewMultiplexClient(t.Context(), ClientOptions{HealthCheck: true})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	client, err := pool.acquire()
	if err != nil {
		t.Fatal(err)
	}
	client.release()
	body, writer := io.Pipe()
	_ = writer.Close()
	client.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		pool.Reset()
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	})
	conn, err := pool.Dial(t.Context(), "example.com:443")
	if conn != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Dial after reset = %v, %v", conn, err)
	}
	if client.count.Load() != 0 || client.healthStreams != 0 {
		t.Fatal("reset leaked a stream")
	}
	if _, err := body.Read(nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("response body still open")
	}
}

func TestPoolIdleCleanup(t *testing.T) {
	ctx := pause.WithDefaultManager(t.Context())
	manager := service.FromContext[pause.Manager](ctx)
	pool, err := NewMultiplexClient(ctx, ClientOptions{MaxConnections: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	first, err := pool.acquire()
	if err != nil {
		t.Fatal(err)
	}
	first.release()
	first.roundTripper = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		pool.CloseIdleConnections() // Pending CONNECT still owns its session.
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	conn, err := pool.Dial(ctx, "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pool.ListenPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pool.CloseIdleConnections()
	manager.DevicePause()
	conn.Close()
	if first.ctx.Err() != nil || len(pool.clients) != 1 {
		t.Fatal("dropped active session")
	}
	packet.Close()
	if first.ctx.Err() == nil || len(pool.clients) != 0 {
		t.Fatal("retained session after last stream closed during sleep")
	}
	manager.DeviceWake()

	next, err := pool.acquire()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetKeepIdleConnections(false)
	if next.ctx.Err() != nil {
		t.Fatal("dropped reserved session")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := next.Dial(canceled, "example.com:443"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if next.ctx.Err() == nil || len(pool.clients) != 0 {
		t.Fatal("canceled dial retained an unreferenced session")
	}
	pool.SetKeepIdleConnections(true)
	reused, err := pool.acquire()
	if err != nil {
		t.Fatal(err)
	}
	reused.release()
	if reused.ctx.Err() != nil {
		t.Fatal("failed to restore session reuse")
	}
	pool.CloseIdleConnections()
	if reused.ctx.Err() == nil {
		t.Fatal("idle session survived explicit cleanup")
	}
}

func TestPoolLimitsAndReset(t *testing.T) {
	pool, err := NewMultiplexClient(t.Context(), ClientOptions{MaxConnections: 2, MaxStreams: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	first, err := pool.acquire()
	if err != nil {
		t.Fatal(err)
	}
	first.release()
	first.count.Store(2)
	if got, err := pool.acquire(); err != nil || got != first {
		t.Fatal("opened session below threshold")
	}
	first.count.Store(3)
	second, err := pool.acquire()
	if err != nil || second == first {
		t.Fatal("did not open second session")
	}
	second.count.Store(4)
	if got, err := pool.acquire(); err != nil || got != first || len(pool.clients) != 2 {
		t.Fatal("did not respect pool cap")
	}
	pool.Reset()
	if got, err := pool.acquire(); err != nil || got == first || got == second {
		t.Fatal("reset reused an old session")
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	pool.Reset()
	if _, err := pool.acquire(); !errors.Is(err, net.ErrClosed) {
		t.Fatal("reset reopened a closed pool")
	}
}

func TestPoolCreatesTransportOnFirstUse(t *testing.T) {
	for _, quic := range []bool{false, true} {
		pool, err := NewMultiplexClient(t.Context(), ClientOptions{QUIC: quic})
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		if len(pool.clients) != 0 {
			t.Fatal("unused pool has a transport")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := pool.Dial(ctx, "example.com:443"); !errors.Is(err, context.Canceled) || len(pool.clients) != 0 {
			t.Fatalf("canceled dial created %d transports, err = %v", len(pool.clients), err)
		}
		client, err := pool.acquire()
		if err != nil {
			t.Fatal(err)
		}
		if len(pool.clients) != 1 || client.roundTripper == nil {
			t.Fatal("first acquisition did not create a transport")
		}
		client.release()
	}
	if _, err := NewMultiplexClient(t.Context(), ClientOptions{QUIC: true, CongestionControl: "invalid"}); err == nil {
		t.Fatal("invalid QUIC configuration accepted at startup")
	}
}

func TestPoolPauseAfterIdleSweep(t *testing.T) {
	for _, checks := range []bool{false, true} {
		ctx := pause.WithDefaultManager(t.Context())
		manager := service.FromContext[pause.Manager](ctx)
		pool, err := NewMultiplexClient(ctx, ClientOptions{HealthCheck: checks})
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		c, err := pool.acquire()
		if err != nil {
			t.Fatal(err)
		}
		pool.CloseIdleConnections()
		c.release()
		manager.DevicePause()
		if len(pool.clients) != 0 || c.ctx.Err() == nil {
			t.Fatal("session survived device pause")
		}
		manager.DeviceWake()
	}
}

func TestMinStreamsWithoutMaxConnections(t *testing.T) {
	pool, err := NewMultiplexClient(t.Context(), ClientOptions{MinStreams: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for i := 0; i < 6; i++ {
		c, err := pool.acquire()
		if err != nil {
			t.Fatal(err)
		}
		defer c.release()
	}
	if len(pool.clients) != 3 {
		t.Fatalf("six streams on %d sessions", len(pool.clients))
	}
}

func TestPoolPauseConcurrentRelease(t *testing.T) {
	ctx := pause.WithDefaultManager(t.Context())
	mgr := service.FromContext[pause.Manager](ctx)
	pool, err := NewMultiplexClient(ctx, ClientOptions{HealthCheck: true})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 50 {
			mgr.DevicePause()
			mgr.NetworkPause()
			mgr.DeviceWake()
			mgr.NetworkWake()
		}
	}()
	for range 50 {
		c, err := pool.acquire()
		if err != nil {
			t.Fatal(err)
		}
		c.updateHealthChecks(1)
		c.closeStream()
	}
	<-done
	mgr.DevicePause()
	if len(pool.clients) != 0 {
		t.Fatal("idle clients retained during pause")
	}
}
