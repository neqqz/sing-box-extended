package trusttunnel

import (
	"errors"
	"net/http"
	"sync"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
)

// http3.Transport evicts its cached connection on any RoundTrip error,
// including an isolated stream reset. Keep the ClientConn until QUIC closes
// or GOAWAY prevents opening new streams.
type h3Transport struct {
	dial    func() (*quic.Conn, error)
	mu      sync.Mutex
	session *h3Session
}

type h3Session struct {
	ready chan struct{}
	conn  *http3.ClientConn
	err   error
}

func (t *h3Transport) getSession() *h3Session {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session == nil {
		s := &h3Session{ready: make(chan struct{})}
		t.session = s
		// The session owns this dial. Individual requests can stop waiting
		// without canceling a handshake shared by other streams.
		go func() {
			defer close(s.ready)
			conn, err := t.dial()
			if err != nil {
				s.err = err
				t.forget(s)
				return
			}
			s.conn = new(http3.Transport).NewClientConn(conn)
		}()
	}
	return t.session
}

func (t *h3Transport) forget(s *h3Session) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session == s {
		t.session = nil
	}
}

func (t *h3Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		s := t.getSession()
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-s.ready:
		}
		if s.err != nil {
			return nil, s.err
		}
		if s.conn.Context().Err() != nil && attempt == 0 {
			t.forget(s)
			continue
		}
		resp, err := s.conn.RoundTrip(req)
		if !errors.Is(err, http3.ErrNoMoreStreams) {
			return resp, err
		}
		// No request stream was opened. Existing streams drain on the old connection.
		t.forget(s)
		if attempt != 0 {
			return nil, err
		}
	}
}
