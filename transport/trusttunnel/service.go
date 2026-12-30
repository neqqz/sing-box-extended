package trusttunnel

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing/common/auth"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/http2"
)

type Handler interface {
	N.TCPConnectionHandler
	N.UDPConnectionHandler
}

type ServiceOptions struct {
	Ctx             context.Context
	Logger          logger.ContextLogger
	Handler         Handler
	FallbackHandler http.Handler
}

type Service struct {
	logger          logger.ContextLogger
	handler         Handler
	fallbackHandler http.Handler

	mu    sync.RWMutex
	users map[string]string // Basic credentials to username, nil after Close
	conns map[*httpConn]string
}

func NewService(options ServiceOptions) *Service {
	return &Service{
		logger:          options.Logger,
		handler:         options.Handler,
		users:           make(map[string]string),
		conns:           make(map[*httpConn]string),
		fallbackHandler: options.FallbackHandler,
	}
}

func (s *Service) UpdateUsers(users map[string]string) {
	next := make(map[string]string, len(users))
	for username, password := range users {
		next[base64.StdEncoding.EncodeToString([]byte(username+":"+password))] = username
	}
	s.replaceUsers(next)
}

func (s *Service) Close() error {
	s.replaceUsers(nil)
	return nil
}

func (s *Service) replaceUsers(next map[string]string) {
	s.mu.Lock()
	if s.users == nil {
		s.mu.Unlock()
		return
	}
	var revoked []*httpConn
	for conn, token := range s.conns {
		if name, ok := next[token]; !ok || name != s.users[token] {
			revoked = append(revoked, conn)
			delete(s.conns, conn)
		}
	}
	s.users = next
	s.mu.Unlock()
	for _, conn := range revoked {
		_ = conn.Close()
	}
}

func (s *Service) trackConn(token, username string, conn *httpConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The user list can change while the CONNECT target is being parsed.
	if name, ok := s.users[token]; !ok || name != username {
		return false
	}
	s.conns[conn] = token
	return true
}

func (s *Service) untrackConn(conn *httpConn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
}

type serverTCPConn struct {
	stream httpConn
	tcpConn
	closedWG sync.WaitGroup
}

func (s *Service) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	token, parsed := parseAuth(request.Header.Get("Proxy-Authorization"))
	s.mu.RLock()
	username, known := s.users[token]
	s.mu.RUnlock()
	if !parsed || !known || request.Method != http.MethodConnect {
		if s.fallbackHandler != nil {
			s.fallbackHandler.ServeHTTP(writer, request)
			return
		}
		http.NotFound(writer, request)
		if known && parsed {
			s.badRequest(request.Context(), request, E.New("unexpected HTTP method ", request.Method))
		} else {
			s.badRequest(request.Context(), request, E.New("authorization failed"))
		}
		return
	}
	destination := M.ParseSocksaddr(request.Host).Unwrap()
	switch destination.Fqdn {
	case HealthCheckMagicAddress:
		writer.WriteHeader(http.StatusOK)
		_ = request.Body.Close()
		return
	case ICMPMagicAddress:
		writer.WriteHeader(http.StatusNotImplemented)
		_ = request.Body.Close()
		return
	case UDPMagicAddress:
		// Destinations are carried in individual datagrams.
	default:
		if !destination.IsValid() {
			http.NotFound(writer, request)
			s.badRequest(request.Context(), request, E.New("invalid CONNECT host: ", request.Host))
			return
		}
	}

	peer := M.ParseSocksaddr(request.RemoteAddr)
	local, _ := request.Context().Value(http.LocalAddrContextKey).(net.Addr)
	var conn *httpConn
	var tcp *serverTCPConn
	if destination.Fqdn == UDPMagicAddress {
		conn = &httpConn{udpIPv6: request.Header.Get(udpFamilyHeader) == "offer-v1"}
	} else {
		// Keep the stream, TCP adapter and close notification in one allocation.
		tcp = new(serverTCPConn)
		conn = &tcp.stream
		tcp.httpConn = conn
		conn.done = &tcp.closedWG
		conn.done.Add(1)
	}
	conn.writer = writer
	conn.body = request.Body
	conn.remoteAddr = peer.TCPAddr()
	conn.localAddr = local
	if !s.trackConn(token, username, conn) {
		http.NotFound(writer, request)
		return
	}
	defer s.untrackConn(conn)
	defer conn.Close()
	ctx := auth.ContextWithUser(request.Context(), username)
	// Both the CONNECT flush and NewConnection can block on writes.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.accept(writer); err != nil || conn.closed.Load() || ctx.Err() != nil {
		return
	}

	if tcp == nil {
		if err := s.serveUDP(ctx, conn, peer); err != nil && !isBenignStreamClose(err) && s.logger != nil {
			s.logger.ErrorContext(ctx, E.Cause(err, "read UDP stream from ", request.RemoteAddr))
		}
		return
	}
	if err := s.handler.NewConnection(ctx, &tcp.tcpConn, M.Metadata{
		Protocol: "trusttunnel", Source: peer, Destination: destination,
	}); err == nil {
		conn.done.Wait()
	}
}

// Serialize the initial response with Close, just like subsequent writes.
func (h *httpConn) accept(writer http.ResponseWriter) error {
	h.mtx.Lock()
	defer h.mtx.Unlock()
	if h.closed.Load() {
		return net.ErrClosed
	}
	if h.udpIPv6 {
		writer.Header().Set(udpFamilyHeader, "accept-v1")
	}
	writer.WriteHeader(http.StatusOK)
	return h.flush()
}

// badRequest logs at debug level: every scanner that reaches the HTTP layer
// ends up here, so ERROR would let anyone fill the log.
func (s *Service) badRequest(ctx context.Context, request *http.Request, err error) {
	if s.logger != nil {
		s.logger.DebugContext(ctx, E.Cause(err, "process connection from ", request.RemoteAddr))
	}
}

func isBenignStreamClose(err error) bool {
	var streamErr http2.StreamError
	if errors.As(err, &streamErr) && streamErr.Code == http2.ErrCodeCancel {
		return true
	}
	var quicStreamErr *quic.StreamError
	if errors.As(err, &quicStreamErr) && (quicStreamErr.ErrorCode == quic.StreamErrorCode(http3.ErrCodeRequestCanceled) || quicStreamErr.ErrorCode == quic.StreamErrorCode(http3.ErrCodeNoError)) {
		return true
	}
	return errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed)
}
