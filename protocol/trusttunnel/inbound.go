package trusttunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/congestion"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/trusttunnel"
	"github.com/sagernet/sing-box/transport/trusttunnel/obfs"
	"github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"

	"golang.org/x/net/http2"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.TrustTunnelInboundOptions](registry, C.TypeTrustTunnel, NewInbound)
}

func parseFallback(server string) (http.Handler, string, error) {
	if server == "" {
		return nil, "", nil
	}
	target := server
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, "", E.New("invalid fallback_server: expected host:port or an HTTP(S) URL")
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u)
			r.Out.Host = u.Host
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.NotFound(w, r)
		},
	}, net.JoinHostPort(u.Hostname(), port), nil
}

// checkSNI возвращает true, если sni разрешён (или проверка выключена).
func checkSNI(allowed []string, sni string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if strings.EqualFold(a, sni) {
			return true
		}
	}
	return false
}

func (h *Inbound) handlerForSNI(sni string) http.Handler {
	if checkSNI(h.options.AllowedSNI, sni) {
		return h.service
	}
	h.logger.Debug("trusttunnel: rejected SNI: ", sni)
	return h.fallbackHandler
}

// HTTP/3 exposes TLS state on the request. HTTP/2 checks the connection once.
func (h *Inbound) http3Handler() http.Handler {
	if len(h.options.AllowedSNI) == 0 {
		return h.service
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var sni string
		if r.TLS != nil {
			sni = r.TLS.ServerName
		}
		if handler := h.handlerForSNI(sni); handler != nil {
			handler.ServeHTTP(w, r)
		} else {
			http.NotFound(w, r)
		}
	})
}

type Inbound struct {
	inbound.Adapter
	ctx             context.Context
	router          adapter.Router
	logger          logger.ContextLogger
	options         option.TrustTunnelInboundOptions
	listener        *listener.Listener
	service         *trusttunnel.Service
	fallbackHandler http.Handler
	fallbackAddr    string
	h2Server        *http2.Server
	http3Server     *http3.Server
	httpTLSConfig   tls.ServerConfig
	http3TLSConfig  tls.ServerConfig
	network         []string
	// Both listeners share the current prefix set and replay cache.
	randomReloader *tls.RandomPrefixReloader
	randomCancel   context.CancelFunc
	replayCache    *tls.ReplayCache

	connsMtx     sync.Mutex
	conns        map[net.Conn]struct{}
	connsClosed  bool
	quicListener io.Closer
}

const tlsHandshakeTimeout = 20 * time.Second

func checkCWND(log logger.ContextLogger, cwnd int, quicEnabled bool) error {
	if cwnd < 0 {
		return E.New("cwnd must be non-negative")
	}
	if cwnd > 0 && !quicEnabled && log != nil {
		log.Warn("trusttunnel: cwnd only applies to QUIC, TCP uses the kernel default")
	}
	return nil
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TrustTunnelInboundOptions) (adapter.Inbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	randomSource := tls.RandomPrefixSource{
		Prefixes:   options.ClientRandomPrefix,
		Secrets:    options.ClientRandomPrefixSecret,
		PrefixFile: options.ClientRandomPrefixFile,
		SecretFile: options.ClientRandomPrefixSecretFile,
	}
	var randomReloader *tls.RandomPrefixReloader
	if randomSource.Enabled() {
		var err error
		randomReloader, err = tls.NewRandomPrefixReloader(randomSource)
		if err != nil {
			return nil, err
		}
	}
	if options.ClientRandomPrefixLen < 0 || options.ClientRandomPrefixLen > 32 {
		return nil, E.New("client_random_prefix_len: must be between 1 and 32 (or 0 for default 8)")
	}
	fallbackHandler, fallbackAddr, err := parseFallback(options.FallbackServer)
	if err != nil {
		return nil, err
	}
	network := options.Network.Build()
	if err = checkCWND(logger, options.CWND, common.Contains(network, N.NetworkUDP)); err != nil {
		return nil, err
	}
	h := &Inbound{
		Adapter: inbound.NewAdapter(C.TypeTrustTunnel, tag),
		ctx:     ctx,
		router:  router,
		logger:  logger,
		options: options,
		network: network, // Default to both HTTP/2 and HTTP/3.
		listener: listener.New(listener.Options{
			Context: ctx,
			Logger:  logger,
			Listen:  options.ListenOptions,
		}),
		randomReloader:  randomReloader,
		fallbackHandler: fallbackHandler,
		fallbackAddr:    fallbackAddr,
	}
	if randomReloader != nil {
		h.replayCache = tls.NewReplayCache()
	}
	h.service = trusttunnel.NewService(trusttunnel.ServiceOptions{
		Ctx:             ctx,
		Logger:          logger,
		Handler:         (*inboundHandler)(h),
		FallbackHandler: h.fallbackHandler,
	})
	h.UpdateUsers(options.Users)
	return h, nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	h.connsMtx.Lock()
	h.connsClosed = false
	h.conns = make(map[net.Conn]struct{})
	h.connsMtx.Unlock()
	scope.Add(h.Close)

	// Горячая замена client_random_prefix / client_random_prefix_secret из файлов.
	prefixCtx := h.ctx
	if h.randomReloader != nil {
		prefixCtx, h.randomCancel = context.WithCancel(h.ctx)
		go h.randomReloader.Run(prefixCtx, 0, h.logger)
	}

	if common.Contains(h.network, N.NetworkTCP) {
		var err error
		h.httpTLSConfig, err = tls.NewServer(h.ctx, h.logger, common.PtrValueOrDefault(h.options.TLS))
		if err != nil {
			return err
		}
		// Не анонсируем QUIC-протокол "h3" на TCP-листенере.
		tcpProtos := common.Filter(h.httpTLSConfig.NextProtos(), func(p string) bool {
			return p != "h3"
		})
		if !common.Contains(tcpProtos, http2.NextProtoTLS) {
			tcpProtos = append([]string{http2.NextProtoTLS}, tcpProtos...)
		}
		h.httpTLSConfig.SetNextProtos(tcpProtos)

		rawListener, err := h.listener.ListenTCP()
		if err != nil {
			return err
		}
		// TCP: pre-TLS peek, проверяем bytes[11:43] ClientHello.Random до хендшейка.
		var prefixChecker *obfs.PrefixChecker
		if h.randomReloader != nil {
			prefixChecker = obfs.NewPrefixChecker(rawListener.Addr(), h.randomReloader, h.options.ClientRandomPrefixLen, h.fallbackAddr, int(h.options.FallbackSNIPort), h.replayCache, h.logger)
		}
		if err = h.httpTLSConfig.Start(); err != nil {
			_ = rawListener.Close()
			return err
		}

		h.h2Server = &http2.Server{
			// like VLESS: no idle close unless idle_timeout is set
			IdleTimeout:                  h.options.IdleTimeout.Build(),
			MaxConcurrentStreams:         1 << 20,
			MaxUploadBufferPerStream:     8 << 20,  // 8 MB
			MaxUploadBufferPerConnection: 16 << 20, // 16 MB
		}
		if h.options.KeepAlivePeriod > 0 {
			h.h2Server.ReadIdleTimeout = h.options.KeepAlivePeriod.Build()
			h.h2Server.PingTimeout = 15 * time.Second
		}
		go h.acceptLoop(prefixCtx, rawListener, prefixChecker)
	}

	// ── UDP / HTTP3 (QUIC) ─────────────────────────────────────────────
	if common.Contains(h.network, N.NetworkUDP) {
		var err error
		// kTLS работает только поверх TCP (H2): на QUIC шифрование идёт в userspace.
		h3TLSOptions := common.PtrValueOrDefault(h.options.TLS)
		h3TLSOptions.KernelTx = false
		h3TLSOptions.KernelRx = false
		h.http3TLSConfig, err = tls.NewServer(h.ctx, h.logger, h3TLSOptions)
		if err != nil {
			return err
		}
		if err = qtls.ConfigureHTTP3(h.http3TLSConfig); err != nil {
			return err
		}
		if err = h.http3TLSConfig.Start(); err != nil {
			return err
		}
		congestionControlFactory, err := congestion.NewCongestionControl(
			h.options.CongestionController, h.options.CWND, ntp.TimeFuncFromContext(h.ctx),
		)
		if err != nil {
			return err
		}
		udpConn, err := h.listener.ListenUDP()
		if err != nil {
			return err
		}
		idleTimeout := h.options.IdleTimeout.Build()
		if idleTimeout == 0 {
			idleTimeout = trusttunnel.DefaultSessionTimeout * 2
		}
		h.http3Server = &http3.Server{
			Handler:     h.http3Handler(),
			IdleTimeout: idleTimeout,
			ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
				conn.SetCongestionControl(congestionControlFactory(conn))
				return ctx
			},
		}
		quicConfig := &quic.Config{
			MaxIdleTimeout:          idleTimeout,
			KeepAlivePeriod:         h.options.KeepAlivePeriod.Build(),
			MaxIncomingStreams:      1 << 60,
			Allow0RTT:               false, // CONNECT не идемпотентен — 0-RTT уязвим к реплею
			DisablePathMTUDiscovery: h.options.DisablePathMTUDiscovery,
		}
		if h.randomReloader != nil {
			reloader := h.randomReloader
			length := tls.RandomPrefixLenOrDefault(h.options.ClientRandomPrefixLen)
			replay := h.replayCache
			quicConfig.ServerClientRandomVerify = func(random [32]byte, clientHello []byte) bool {
				set := reloader.Current()
				if len(set.Secrets) > 0 {
					bind, ok := obfs.ExtractKeyShareFromHandshakeMessage(clientHello)
					if !ok {
						return false
					}
					return tls.MatchRotatingRandomPrefixBound(set.Secrets, length, random[:], bind) && !replay.Seen(random[:])
				}
				return tls.MatchAnyRandomPrefix(set.Prefixes, random[:]) && !replay.Seen(random[:])
			}
		}
		quicListener, err := qtls.ListenEarly(udpConn, h.http3TLSConfig, quicConfig, qtls.ListenOptions{})
		if err != nil {
			return err
		}
		h.quicListener = quicListener
		scope.Add(quicListener.Close)
		go func() {
			_ = h.http3Server.ServeListener(quicListener)
			_ = udpConn.Close()
		}()
	}

	return nil
}

// trackConn регистрирует соединение; false — inbound уже закрыт (соединение
// закрыто здесь же).
func (h *Inbound) trackConn(conn net.Conn) bool {
	h.connsMtx.Lock()
	defer h.connsMtx.Unlock()
	if h.connsClosed {
		_ = conn.Close()
		return false
	}
	if h.conns == nil {
		h.conns = make(map[net.Conn]struct{})
	}
	h.conns[conn] = struct{}{}
	return true
}

func (h *Inbound) untrackConn(conn net.Conn) {
	h.connsMtx.Lock()
	delete(h.conns, conn)
	h.connsMtx.Unlock()
}

func (h *Inbound) Close() error {
	if h.randomCancel != nil {
		h.randomCancel()
	}
	h.connsMtx.Lock()
	h.connsClosed = true
	conns := h.conns
	h.conns = nil
	h.connsMtx.Unlock()
	for conn := range conns {
		_ = conn.Close()
	}
	return common.Close(
		h.listener,
		h.quicListener,
		common.PtrOrNil(h.service),
		common.PtrOrNil(h.http3Server),
		h.httpTLSConfig,
		h.http3TLSConfig,
	)
}

func (h *Inbound) acceptLoop(ctx context.Context, rawListener net.Listener, checker *obfs.PrefixChecker) {
	var delay time.Duration
	for {
		rawConn, err := rawListener.Accept()
		if err != nil {
			if E.IsClosed(err) {
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && (netErr.Timeout() || netErr.Temporary()) {
				delay = min(max(delay*2, 5*time.Millisecond), time.Second)
				h.logger.Warn("trusttunnel: accept: ", err, "; retrying in ", delay)
				select {
				case <-time.After(delay):
					continue
				case <-ctx.Done():
					return
				}
			}
			h.logger.Error("trusttunnel: accept: ", err)
			return
		}
		delay = 0
		// Shutdown must interrupt partial ClientHellos and fallback relays too.
		if !h.trackConn(rawConn) {
			return
		}
		go func() {
			defer h.untrackConn(rawConn)
			trusttunnel.SetTCPCongestionControl(rawConn, h.options.CongestionController)
			conn := rawConn
			if checker != nil {
				var ok bool
				if conn, ok = checker.CheckContext(ctx, rawConn); !ok {
					return
				}
			}
			h.serveConn(conn)
		}()
	}
}

func (h *Inbound) serveConn(rawConn net.Conn) {
	ctx, cancel := context.WithTimeout(h.ctx, tlsHandshakeTimeout)
	tlsConn, err := tls.ServerHandshake(ctx, rawConn, h.httpTLSConfig)
	cancel()
	if err != nil {
		h.logger.Debug("trusttunnel: TLS handshake failed: ", err)
		rawConn.Close()
		return
	}
	state := tlsConn.ConnectionState()
	if state.NegotiatedProtocol != http2.NextProtoTLS {
		tlsConn.Close()
		return
	}
	handler := h.handlerForSNI(state.ServerName)
	if handler == nil {
		tlsConn.Close()
		return
	}
	h.h2Server.ServeConn(tlsConn, &http2.ServeConnOpts{Context: h.ctx, Handler: handler})
}

func (h *Inbound) UpdateUsers(users []option.TrustTunnelUser) {
	userMap := make(map[string]string, len(users))
	for _, u := range users {
		userMap[u.Name] = u.Password
	}
	h.service.UpdateUsers(userMap)
}

func (h *Inbound) Options() option.TrustTunnelInboundOptions {
	return h.options
}

type inboundHandler Inbound

func (h *inboundHandler) metadata(ctx context.Context, metadata M.Metadata, kind string) adapter.InboundContext {
	user, _ := auth.UserFromContext[string](ctx)
	if user != "" {
		h.logger.InfoContext(ctx, "[", user, "] inbound ", kind, " to ", metadata.Destination)
	} else {
		h.logger.InfoContext(ctx, "inbound ", kind, " to ", metadata.Destination)
	}
	return adapter.InboundContext{
		Inbound:     h.Tag(),
		InboundType: h.Type(),
		//nolint:staticcheck
		InboundDetour: h.options.Detour,
		Source:        metadata.Source,
		Destination:   metadata.Destination,
		User:          user,
	}
}

func (h *inboundHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	ctx = log.ContextWithNewID(ctx)
	h.router.RouteConnectionEx(ctx, conn, h.metadata(ctx, metadata, "connection"), nil)
	return nil
}

func (h *inboundHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	ctx = log.ContextWithNewID(ctx)
	h.router.RoutePacketConnectionEx(ctx, conn, h.metadata(ctx, metadata, "packet connection"), nil)
	return nil
}
