package trusttunnel

import (
	"encoding/base64"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/sagernet/sing/common/network"
)

const (
	UDPMagicAddress           = "_udp2"
	HealthCheckMagicAddress   = "_check"
	ICMPMagicAddress          = "_icmp"
	DefaultHealthCheckTimeout = 7 * time.Second
	DefaultSessionTimeout     = 30 * time.Second

	AuthBasicPrefix = "Basic "

	MaxUDPPadding = 255
)

func buildAuth(username, password string) string {
	credentials := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	return AuthBasicPrefix + credentials
}

func parseAuth(auth string) (string, bool) {
	if len(auth) < len(AuthBasicPrefix) || !strings.EqualFold(auth[:len(AuthBasicPrefix)], AuthBasicPrefix) {
		return "", false
	}
	return strings.TrimSpace(auth[len(AuthBasicPrefix):]), true
}

func parse16BytesIP(rawIP [16]byte) netip.Addr {
	if [12]byte(rawIP[:12]) == [12]byte{} {
		return netip.AddrFrom4([4]byte(rawIP[12:]))
	}
	return netip.AddrFrom16(rawIP)
}

func buildPaddingIP(addr netip.Addr) (ip [16]byte) {
	if addr.Is4() {
		copy(ip[12:], addr.AsSlice())
		return ip
	}
	return addr.As16()
}

func randomUDPPaddingLength(min, max int) int {
	if max <= 0 || min < 0 || max < min {
		return 0
	}
	if max == min {
		return min
	}
	return min + rand.IntN(max-min+1)
}

const asciiLetters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func fillRandomASCII(dst []byte) {
	// Ten 6-bit samples per word. Reject 62 and 63 to keep all 62
	// alphanumeric characters equally likely.
	for len(dst) > 0 {
		bits := rand.Uint64()
		for range 10 {
			index := bits & 63
			bits >>= 6
			if index < uint64(len(asciiLetters)) {
				dst[0] = asciiLetters[index]
				dst = dst[1:]
				if len(dst) == 0 {
					return
				}
			}
		}
	}
}

// A stream is published only after CONNECT succeeds. The body and writer
// are immutable thereafter. Reads must never wait for a flow-controlled write.
type httpConn struct {
	writer     io.Writer
	body       io.ReadCloser
	cancelFn   func()
	client     *Client
	remoteAddr net.Addr
	localAddr  net.Addr
	done       *sync.WaitGroup
	closeOnce  sync.Once
	closed     atomic.Bool
	udpIPv6    bool
	mtx        sync.Mutex
}

func (h *httpConn) Close() error {
	h.closeOnce.Do(func() {
		h.closed.Store(true)
		// Interrupt a stalled write before waiting for it. Do not let the HTTP
		// handler return while any goroutine can still use its ResponseWriter.
		if h.cancelFn != nil {
			h.cancelFn()
		}
		// Expiring an idle HTTP/2 writer resets the stream instead of
		// sending EOF. Only interrupt writes that are still in progress.
		if !h.mtx.TryLock() {
			if w, ok := h.writer.(http.ResponseWriter); ok {
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now())
			}
			h.mtx.Lock()
		}
		if closer, ok := h.writer.(io.Closer); ok {
			_ = closer.Close()
		}
		h.mtx.Unlock()
		if h.body != nil {
			_ = h.body.Close()
		}
		if h.client != nil {
			h.client.closeStream()
		}
		if h.done != nil {
			h.done.Done()
		}
	})
	return nil
}

func (h *httpConn) writeFlush(p []byte) (int, error) {
	h.mtx.Lock()
	defer h.mtx.Unlock()
	// Reset cancels the session synchronously, but pipe cleanup is asynchronous.
	if h.closed.Load() || (h.client != nil && h.client.ctx.Err() != nil) {
		return 0, net.ErrClosed
	}
	n, err := h.writer.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err == nil && h.client == nil {
		err = h.flush()
	}
	return n, err
}

func (h *httpConn) flush() error {
	switch w := h.writer.(type) {
	case interface{ FlushError() error }:
		return w.FlushError()
	case http.Flusher:
		w.Flush()
	}
	return nil
}

func (h *httpConn) RemoteAddr() net.Addr {
	if h.remoteAddr != nil {
		return h.remoteAddr
	}
	return &net.TCPAddr{}
}

func (h *httpConn) LocalAddr() net.Addr {
	if h.localAddr != nil {
		return h.localAddr
	}
	return &net.TCPAddr{}
}

// Deadlines are not supported: returning os.ErrInvalid makes sing-box wrap the
// conn with deadline.NewConn (NeedAdditionalReadDeadline), which emulates them
// without closing the stream from a timer.
func (h *httpConn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (h *httpConn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (h *httpConn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }

func (h *httpConn) NeedAdditionalReadDeadline() bool { return true }

var (
	_ net.Conn      = (*tcpConn)(nil)
	_ N.WriteCloser = (*tcpConn)(nil)
)

type tcpConn struct{ *httpConn }

func (t *tcpConn) Read(b []byte) (int, error) {
	if t.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := t.body.Read(b)
	if n > 0 {
		t.client.recordRead()
	}
	return n, err
}

func (t *tcpConn) Write(b []byte) (int, error) {
	return t.writeFlush(b)
}

func (t *tcpConn) CloseWrite() error {
	closer, ok := t.writer.(io.Closer)
	if !ok {
		// A ResponseWriter sends EOF only when ServeHTTP returns. Close
		// the stream so neither peer waits for the other to finish reading.
		return t.Close()
	}
	t.mtx.Lock()
	defer t.mtx.Unlock()
	if t.closed.Load() {
		return net.ErrClosed
	}
	return closer.Close()
}

// ValidatePadding rejects ranges that would silently corrupt the stream.
func ValidatePadding(name string, min, max, limit int) error {
	if min < 0 || max < min || max > limit {
		return fmt.Errorf("%s: need 0 <= min <= max <= %d, got [%d, %d]", name, limit, min, max)
	}
	return nil
}
