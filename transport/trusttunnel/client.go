package trusttunnel

import (
	"context"
	stdtls "crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/common/congestion"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/xray/utils"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/sagernet/quic-go"
	quiccongestion "github.com/sagernet/quic-go/congestion"
	qtls "github.com/sagernet/sing-quic"
	"golang.org/x/net/http2"
)

type ClientOptions struct {
	Dialer                  N.Dialer
	TLSConfig               tls.Config
	Server                  M.Socksaddr
	Username                string
	Password                string
	QUIC                    bool
	DisablePathMTUDiscovery bool
	IdleTimeout             time.Duration
	KeepAlivePeriod         time.Duration
	CongestionControl       string
	CWND                    int
	HealthCheck             bool
	MaxConnections          int
	MinStreams              int
	MaxStreams              int
	UDPPaddingMin           int
	UDPPaddingMax           int
	UserAgent               string
}

type Client struct {
	ctx           context.Context
	cancel        context.CancelFunc
	server        M.Socksaddr
	serverURL     *url.URL
	headers       http.Header
	udpOnce       sync.Once
	udpHeaders    http.Header
	roundTripper  http.RoundTripper
	pool          *MultiplexClient
	pause         pause.Manager
	healthMu      sync.Mutex
	healthStreams int
	stopChecks    context.CancelFunc
	healthCheck   bool
	lastRead      atomic.Int64
	count         atomic.Int64
	udpPaddingMin int
	udpPaddingMax int
}

// HTTP/2 CloseIdleConnections skips sockets with streams still canceling.
// Tie each socket to the session and unregister it on ordinary transport close.
type sessionConn struct {
	net.Conn
	stop func() bool
}

func (c *sessionConn) Close() error {
	if c.stop() {
		return c.Conn.Close()
	}
	return nil
}

func NewClient(ctx context.Context, options ClientOptions) (*Client, error) {
	factory, err := clientFactory(ctx, options)
	if err != nil {
		return nil, err
	}
	client := factory()
	if client.healthCheck && client.pause != nil {
		handle := client.pause.RegisterCallback(func(int) { client.updateHealthChecks(0) })
		context.AfterFunc(client.ctx, func() { client.pause.UnregisterCallback(handle) })
	}
	return client, nil
}

// Validate and prepare shared configuration even if the pool is never used.
func clientFactory(ctx context.Context, options ClientOptions) (func() *Client, error) {
	var congestionControl func(*quic.Conn) quiccongestion.CongestionControl
	alpn := http2.NextProtoTLS
	if options.QUIC {
		var err error
		congestionControl, err = congestion.NewCongestionControl(options.CongestionControl, options.CWND, ntp.TimeFuncFromContext(ctx))
		if err != nil {
			return nil, err
		}
		alpn = "h3"
	}
	if options.TLSConfig != nil && len(options.TLSConfig.NextProtos()) == 0 {
		options.TLSConfig.SetNextProtos([]string{alpn})
	}
	return func() *Client { return newClient(ctx, options, congestionControl) }, nil
}

func newClient(ctx context.Context, options ClientOptions, congestionControl func(*quic.Conn) quiccongestion.CongestionControl) *Client {
	ctx, cancel := context.WithCancel(ctx)
	ua := options.UserAgent
	if ua == "" {
		ua = utils.ChromeUA
	} else if strings.EqualFold(ua, "none") {
		ua = ""
	}
	client := &Client{
		ctx:       ctx,
		cancel:    cancel,
		server:    options.Server,
		serverURL: &url.URL{Scheme: "https", Host: options.Server.String()},
		headers: http.Header{
			"Proxy-Authorization": {buildAuth(options.Username, options.Password)},
			"User-Agent":          {ua},
		},
		pause:         service.FromContext[pause.Manager](ctx),
		healthCheck:   options.HealthCheck,
		udpPaddingMin: options.UDPPaddingMin,
		udpPaddingMax: options.UDPPaddingMax,
	}
	if options.QUIC {
		idleTimeout := options.IdleTimeout
		if idleTimeout == 0 {
			idleTimeout = DefaultSessionTimeout * 2
		}
		quicConfig := &quic.Config{
			MaxIncomingStreams:      -1, // HTTP/3 forbids server-initiated bidirectional streams.
			Versions:                []quic.Version{quic.SupportedVersions()[0]},
			MaxIdleTimeout:          idleTimeout,
			KeepAlivePeriod:         options.KeepAlivePeriod,
			DisablePathMTUDiscovery: options.DisablePathMTUDiscovery,
		}
		client.roundTripper = &h3Transport{
			dial: func() (*quic.Conn, error) {
				udpConn, err := options.Dialer.DialContext(ctx, N.NetworkUDP, client.server)
				if err != nil {
					return nil, err
				}
				var conn *quic.Conn
				if qd, ok := options.TLSConfig.(tls.QUICDialer); ok {
					conn, err = qd.DialEarly(ctx, bufio.NewUnbindPacketConn(udpConn), udpConn.RemoteAddr(), quicConfig.Clone())
				} else {
					conn, err = qtls.DialEarly(ctx, udpConn, options.TLSConfig, quicConfig.Clone(), nil)
				}
				if err != nil {
					_ = udpConn.Close()
					return nil, err
				}
				conn.SetCongestionControl(congestionControl(conn))
				// A custom dialer owns its socket, including after GOAWAY.
				stop := context.AfterFunc(client.ctx, func() { _ = conn.CloseWithError(0, "") })
				context.AfterFunc(conn.Context(), func() { stop(); _ = udpConn.Close() })
				return conn, nil
			},
		}
	} else {
		dialer := options.Dialer
		if options.TLSConfig != nil {
			dialer = tls.NewDialer(dialer, options.TLSConfig)
		}
		h2Transport := &http2.Transport{IdleConnTimeout: options.IdleTimeout, AllowHTTP: true}
		if dialer != nil {
			h2Transport.DialTLSContext = func(ctx context.Context, network, _ string, _ *stdtls.Config) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, client.server)
				if err != nil {
					return nil, err
				}
				stop := context.AfterFunc(client.ctx, func() { _ = conn.Close() })
				return &sessionConn{Conn: conn, stop: stop}, nil
			}
		}
		// By default, rely on common/dialer's TCP keepalive (5m/75s, same as VLESS)
		// instead of sending periodic H2 PING frames that wake mobile radios.
		if options.KeepAlivePeriod > 0 {
			h2Transport.ReadIdleTimeout = options.KeepAlivePeriod
			h2Transport.PingTimeout = DefaultHealthCheckTimeout
		}
		client.roundTripper = h2Transport
	}
	return client
}

func nextHealthCheckInterval() time.Duration {
	// Jitter ±25% around DefaultHealthCheckTimeout to avoid a rigid 7s beacon.
	base := DefaultHealthCheckTimeout
	jitterRange := int64(base / 2) // [-25%, +25%]
	return base - base/4 + time.Duration(rand.Int64N(jitterRange+1))
}

func (c *Client) recordRead() {
	if c != nil && c.healthCheck {
		c.lastRead.Store(time.Now().UnixNano())
	}
}

// Only established streams need probes. Stop the timer and any pending
// probe on pause, then give the transport a full interval after wake.
func (c *Client) updateHealthChecks(delta int) {
	c.healthMu.Lock()
	defer c.healthMu.Unlock()
	c.healthStreams += delta
	if c.healthStreams == 0 || c.ctx.Err() != nil || (c.pause != nil && c.pause.IsPaused()) {
		if c.stopChecks != nil {
			c.stopChecks()
			c.stopChecks = nil
		}
		return
	}
	if c.stopChecks == nil {
		ctx, cancel := context.WithCancel(c.ctx)
		// Short sessions usually end before the first probe is due.
		interval := nextHealthCheckInterval()
		start := time.AfterFunc(interval, func() { c.loopHealthCheck(ctx, interval) })
		c.stopChecks = func() {
			start.Stop()
			cancel()
		}
	}
}

func (c *Client) loopHealthCheck(ctx context.Context, interval time.Duration) {
	var timer *time.Timer
	for ctx.Err() == nil {
		delay := interval - time.Since(time.Unix(0, c.lastRead.Load()))
		if delay <= 0 {
			probeCtx, cancel := context.WithTimeout(ctx, DefaultHealthCheckTimeout)
			err := c.probe(probeCtx)
			cancel()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				_ = c.Close()
				return
			}
			interval = nextHealthCheckInterval()
			delay = interval
		}
		if timer == nil {
			timer = time.NewTimer(delay)
			defer timer.Stop()
		} else {
			timer.Reset(delay)
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}

func (c *Client) contextErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.ctx.Err()
}

func (c *Client) openStream(ctx context.Context, host string, remote net.Addr) (*httpConn, context.Context, error) {
	// Pooled clients reserve the stream under the pool lock.
	if c.pool == nil {
		c.count.Add(1)
	}
	if err := c.contextErr(ctx); err != nil {
		c.release()
		return nil, nil, err
	}
	// The dial context governs establishment only. A successful tunnel belongs
	// to the session, even when the caller immediately cancels its dial timeout.
	requestCtx, cancel := context.WithCancel(c.ctx)
	var stop func() bool
	if ctx.Done() != nil {
		stop = context.AfterFunc(ctx, cancel)
	}
	reader, writer := io.Pipe()
	request := c.newConnectRequest(requestCtx, host)
	request.Body = reader
	if host == UDPMagicAddress {
		c.udpOnce.Do(func() {
			c.udpHeaders = c.headers.Clone()
			c.udpHeaders.Set(udpFamilyHeader, "offer-v1")
		})
		request.Header = c.udpHeaders
	}
	response, err := c.roundTripper.RoundTrip(request)
	if stop != nil {
		stop()
	}
	fatal := err != nil && isFatalTransportError(err)
	if ctx.Err() != nil {
		err = ctx.Err()
		fatal = false
	} else if err == nil && requestCtx.Err() != nil {
		// Reset can cancel the session while CONNECT returns a successful response.
		err = requestCtx.Err()
	} else if err == nil && response.StatusCode != http.StatusOK {
		err = fmt.Errorf("unexpected status code: %d", response.StatusCode)
		fatal = response.StatusCode == http.StatusProxyAuthRequired
	}
	if err != nil {
		cancel()
		_ = reader.CloseWithError(err)
		_ = writer.CloseWithError(err)
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		c.release()
		if fatal {
			_ = c.Close()
		}
		return nil, nil, err
	}
	// The HTTP/3 upload may be blocked reading the pipe when the session
	// ends. Canceling the request alone cannot interrupt that read.
	stopUpload := context.AfterFunc(requestCtx, func() { _ = reader.Close() })
	conn := &httpConn{
		writer:     writer,
		body:       response.Body,
		cancelFn:   func() { stopUpload(); cancel(); _ = reader.Close() },
		remoteAddr: remote,
		client:     c,
		udpIPv6:    host == UDPMagicAddress && response.Header.Get(udpFamilyHeader) == "accept-v1",
	}
	if c.healthCheck {
		c.recordRead()
		c.updateHealthChecks(1)
	}
	return conn, requestCtx, nil
}

func (c *Client) closeStream() {
	if c.healthCheck {
		c.updateHealthChecks(-1)
	}
	c.release()
}

func (c *Client) release() {
	if c.count.Add(-1) == 0 && c.pool != nil && (c.pool.dropIdle.Load() || (c.pause != nil && c.pause.IsPaused())) {
		c.pool.CloseIdleConnections()
	}
}

func isFatalTransportError(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var streamErr http2.StreamError
	if errors.As(err, &streamErr) {
		return false
	}
	var quicStreamErr *quic.StreamError
	if errors.As(err, &quicStreamErr) {
		return false
	}
	var quicIdleErr *quic.IdleTimeoutError
	if errors.As(err, &quicIdleErr) {
		return false
	}
	return true
}

func (c *Client) newConnectRequest(ctx context.Context, host string) *http.Request {
	// Both transports treat the session URL and headers as read-only.
	// Each stream owns its authority, body and cancellation context.
	return (&http.Request{
		Method:        http.MethodConnect,
		URL:           c.serverURL,
		Header:        c.headers,
		Host:          host,
		ContentLength: -1,
	}).WithContext(ctx)
}

func (c *Client) Dial(ctx context.Context, host string) (net.Conn, error) {
	conn, _, err := c.openStream(ctx, host, M.ParseSocksaddr(host).TCPAddr())
	if err != nil {
		return nil, err
	}
	return &tcpConn{conn}, nil
}

func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	conn, _, err := c.openPacket(ctx, c.server.UDPAddr())
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (c *Client) openPacket(ctx context.Context, remote net.Addr) (*clientPacketConn, context.Context, error) {
	conn, streamCtx, err := c.openStream(ctx, UDPMagicAddress, remote)
	if err != nil {
		return nil, nil, err
	}
	return &clientPacketConn{httpConn: conn, paddingMin: c.udpPaddingMin, paddingMax: c.udpPaddingMax}, streamCtx, nil
}

func (c *Client) Close() error {
	c.cancel()
	if c.healthCheck {
		c.updateHealthChecks(0)
	}
	if t, ok := c.roundTripper.(*http2.Transport); ok {
		t.CloseIdleConnections()
	}
	return nil
}

func (c *Client) HealthCheck(ctx context.Context) error {
	// Manual probes may have a caller context independent of the session.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	return c.probe(ctx)
}

func (c *Client) probe(ctx context.Context) error {
	if err := c.contextErr(ctx); err != nil {
		return err
	}
	req := c.newConnectRequest(ctx, HealthCheckMagicAddress)
	response, err := c.roundTripper.RoundTrip(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if err := c.contextErr(ctx); err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status code: %d", response.StatusCode)
	}
	c.recordRead()
	return nil
}

const defaultMaxConnections = 8

type MultiplexClient struct {
	mutex           sync.Mutex
	ctx             context.Context
	newClient       func() *Client
	maxConnections  int
	streamThreshold int
	clients         []*Client
	closed          bool
	dropIdle        atomic.Bool
	unregisterPause func()
}

func NewMultiplexClient(ctx context.Context, options ClientOptions) (*MultiplexClient, error) {
	if options.MaxConnections < 0 || options.MinStreams < 0 || options.MaxStreams < 0 {
		return nil, errors.New("multiplex limits must be non-negative")
	}
	if options.MaxConnections == 0 && options.MaxStreams == 0 {
		options.MaxConnections = defaultMaxConnections
		if options.MinStreams == 0 {
			options.MinStreams = 5
		}
	}
	factory, err := clientFactory(ctx, options)
	if err != nil {
		return nil, err
	}
	threshold := options.MaxStreams
	if threshold <= 0 && options.MaxConnections > 0 {
		threshold = max(1, options.MinStreams)
	}
	pool := &MultiplexClient{
		ctx:             ctx,
		newClient:       factory,
		maxConnections:  options.MaxConnections,
		streamThreshold: threshold,
	}
	// Register once outside the pool lock. The pause manager invokes callbacks
	// under its own lock, so creating clients must never register callbacks.
	if manager := service.FromContext[pause.Manager](ctx); manager != nil {
		handle := manager.RegisterCallback(func(event int) {
			if event == pause.EventDevicePaused || event == pause.EventNetworkPause {
				pool.CloseIdleConnections()
			}
			if options.HealthCheck {
				pool.mutex.Lock()
				defer pool.mutex.Unlock()
				for _, c := range pool.clients {
					c.updateHealthChecks(0)
				}
			}
		})
		pool.unregisterPause = sync.OnceFunc(func() { manager.UnregisterCallback(handle) })
	}
	return pool, nil
}

func (c *MultiplexClient) Dial(ctx context.Context, host string) (net.Conn, error) {
	t, err := c.acquireContext(ctx)
	if err != nil {
		return nil, err
	}
	return t.Dial(ctx, host)
}

func (c *MultiplexClient) DialPacket(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	if err := ValidateUDPAddress(destination); err != nil {
		return nil, err
	}
	t, err := c.acquireContext(ctx)
	if err != nil {
		return nil, err
	}
	conn, _, err := t.openPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	bound := newBoundPacketConn(conn, destination)
	if bound.destinationErr != nil {
		_ = conn.Close()
		return nil, bound.destinationErr
	}
	return bound, nil
}

func (c *MultiplexClient) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	conn, _, err := c.ListenPacketWithContext(ctx)
	return conn, err
}

// ListenPacketWithContext returns the stream lifetime for work such as DNS.
// Closing the socket or resetting the session cancels the returned context.
func (c *MultiplexClient) ListenPacketWithContext(ctx context.Context) (N.NetPacketConn, context.Context, error) {
	t, err := c.acquireContext(ctx)
	if err != nil {
		return nil, nil, err
	}
	conn, streamCtx, err := t.openPacket(ctx, t.server.UDPAddr())
	if err != nil {
		return nil, nil, err
	}
	return conn, streamCtx, nil
}

func (c *MultiplexClient) SetKeepIdleConnections(keep bool) {
	c.dropIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *MultiplexClient) CloseIdleConnections() {
	c.mutex.Lock()
	// The default pool fits on the stack during device and network pauses.
	var local [defaultMaxConnections]*Client
	idle := local[:0]
	active := c.clients[:0]
	for _, client := range c.clients {
		if client.count.Load() == 0 {
			idle = append(idle, client)
		} else {
			active = append(active, client)
		}
	}
	clear(c.clients[len(active):])
	c.clients = active
	c.mutex.Unlock()
	for _, client := range idle {
		_ = client.Close()
	}
}

func (c *MultiplexClient) Reset() { _ = c.closeClients(false) }

func (c *MultiplexClient) Close() error {
	if c.unregisterPause != nil {
		c.unregisterPause()
	}
	return c.closeClients(true)
}

func (c *MultiplexClient) closeClients(permanent bool) error {
	c.mutex.Lock()
	c.closed = c.closed || permanent
	clients := c.clients
	c.clients = nil
	c.mutex.Unlock()
	var errs []error
	for _, client := range clients {
		if err := client.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *MultiplexClient) acquireContext(ctx context.Context) (*Client, error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	client, err := c.getClientLocked()
	if err == nil {
		// Idle cleanup must not race a pending CONNECT.
		client.count.Add(1)
	}
	return client, err
}

func (c *MultiplexClient) getClientLocked() (*Client, error) {
	if c.closed {
		return nil, net.ErrClosed
	}
	if err := c.ctx.Err(); err != nil {
		return nil, err
	}
	var best *Client
	live := c.clients[:0]
	for _, client := range c.clients {
		if client.ctx.Err() != nil {
			_ = client.Close()
			continue
		}
		live = append(live, client)
		if best == nil || client.count.Load() < best.count.Load() {
			best = client
		}
	}
	clear(c.clients[len(live):])
	c.clients = live
	// max_connections caps the pool. max_streams takes priority when set.
	if best != nil && (c.streamThreshold <= 0 || (c.maxConnections > 0 && len(live) >= c.maxConnections) || best.count.Load() < int64(c.streamThreshold)) {
		return best, nil
	}
	client := c.newClient()
	client.pool = c
	c.clients = append(c.clients, client)
	return client, nil
}
