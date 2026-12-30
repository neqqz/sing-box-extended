package trusttunnel

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// A single _udp2 stream can contain multiple local sockets talking to the
// same peer. Keep the original client address and port verbatim for replies.
// The authenticated transport peer remains the source for routing metadata.
type udpPair struct {
	client [18]byte
	target M.Socksaddr
}

const (
	udpFlowTimeout   = 120 * time.Second
	maxUDPFlows      = 1024
	maxFlowPackets   = 64
	maxUDPQueueBytes = 16 << 20
)

type udpMux struct {
	stream *httpConn
	header [requestHeader]byte
	mu     sync.Mutex
	flows  map[udpPair]*udpFlow
	queued int64
	timer  *time.Timer
}

type udpFlow struct {
	mux         *udpMux
	pair        udpPair
	small       [4]*buf.Buffer
	packets     []*buf.Buffer
	head, count int
	ready       *sync.Cond
	waiters     int
	deadline    time.Time
	wake        *time.Timer
	options     N.ReadWaitOptions
	lastActive  time.Time
}

func (s *Service) serveUDP(ctx context.Context, stream *httpConn, peer M.Socksaddr) error {
	mux := &udpMux{stream: stream, flows: make(map[udpPair]*udpFlow)}
	defer mux.close()
	for {
		pair, packet, err := readDatagram(stream.body, &mux.header, stream.udpIPv6)
		if err != nil {
			return err
		}
		if flow := mux.enqueue(pair, packet); flow != nil {
			go func() {
				if err := s.handler.NewPacketConnection(ctx, flow, M.Metadata{Protocol: "trusttunnel", Source: peer, Destination: flow.pair.target}); err != nil {
					_ = flow.Close()
				}
			}()
		}
	}
}

// The pool rounds allocations up to size classes. Buffer.Cap reports the
// requested size, and Bytes omits the consumed app-name prefix.
func retainedPacketBytes(p *buf.Buffer) int64 {
	return int64(p.Start() + cap(p.Bytes()))
}

// Return a flow only on its first packet. Bound both the per-flow backlog
// and aggregate memory so a slow destination cannot block the other flows.
func (m *udpMux) enqueue(pair udpPair, payload *buf.Buffer) *udpFlow {
	m.mu.Lock()
	defer m.mu.Unlock()
	size := retainedPacketBytes(payload)
	if m.queued+size > maxUDPQueueBytes {
		payload.Release()
		return nil
	}
	f := m.flows[pair]
	fresh := f == nil
	if fresh {
		if len(m.flows) >= maxUDPFlows {
			payload.Release()
			return nil
		}
		f = &udpFlow{mux: m, pair: pair}
		f.packets = f.small[:]
		m.flows[pair] = f
		if m.timer == nil {
			m.timer = time.AfterFunc(udpFlowTimeout, m.expire)
		} else if len(m.flows) == 1 {
			m.timer.Reset(udpFlowTimeout)
		}
	}
	// Keep short bursts inline. Allocate the full ring only on overflow.
	if f.count == len(f.packets) {
		if f.count == maxFlowPackets {
			payload.Release()
			return nil
		}
		grown := make([]*buf.Buffer, maxFlowPackets)
		n := copy(grown, f.packets[f.head:])
		copy(grown[n:], f.packets[:f.head])
		clear(f.small[:])
		f.packets, f.head = grown, 0
	}
	f.packets[(f.head+f.count)%len(f.packets)] = payload
	f.count++
	f.lastActive = time.Now()
	m.queued += size
	if f.waiters > 0 {
		f.ready.Signal()
	}
	if fresh {
		return f
	}
	return nil
}

func (m *udpMux) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.flows {
		f.closeLocked()
	}
}

// One idle timer per _udp2 stream. Traffic only updates lastActive, so
// neither direction has to touch the timer on the packet path.
func (m *udpMux) expire() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	next := udpFlowTimeout
	for _, f := range m.flows {
		if remaining := udpFlowTimeout - now.Sub(f.lastActive); remaining <= 0 {
			f.closeLocked()
		} else {
			next = min(next, remaining)
		}
	}
	if len(m.flows) != 0 {
		m.timer.Reset(next)
	}
}

func (f *udpFlow) closeLocked() {
	if f.mux.flows[f.pair] != f {
		return
	}
	delete(f.mux.flows, f.pair)
	if len(f.mux.flows) == 0 {
		f.mux.timer.Stop()
	}
	if f.wake != nil {
		f.wake.Stop()
	}
	for f.count > 0 {
		f.popLocked().Release()
	}
	f.packets = nil
	if f.ready != nil {
		f.ready.Broadcast()
	}
}

func (f *udpFlow) popLocked() *buf.Buffer {
	p := f.packets[f.head]
	f.packets[f.head] = nil
	f.head = (f.head + 1) % len(f.packets)
	f.count--
	f.mux.queued -= retainedPacketBytes(p)
	return p
}

func (f *udpFlow) Close() error {
	f.mux.mu.Lock()
	defer f.mux.mu.Unlock()
	f.closeLocked()
	return nil
}

func (f *udpFlow) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	f.options = options
	return false
}

func (f *udpFlow) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	f.mux.mu.Lock()
	for f.packets != nil {
		if !f.deadline.IsZero() && !time.Now().Before(f.deadline) {
			f.mux.mu.Unlock()
			return nil, M.Socksaddr{}, os.ErrDeadlineExceeded
		}
		if f.count > 0 {
			p := f.popLocked()
			f.mux.mu.Unlock()
			return f.options.Copy(p), f.pair.target, nil
		}
		if f.ready == nil {
			f.ready = sync.NewCond(&f.mux.mu)
		}
		f.waiters++
		if f.waiters == 1 {
			f.updateTimerLocked()
		}
		f.ready.Wait()
		f.waiters--
		if f.waiters == 0 && f.wake != nil {
			f.wake.Stop()
		}
	}
	f.mux.mu.Unlock()
	return nil, M.Socksaddr{}, net.ErrClosed
}

// Only blocked readers need a timer. Queued packets check the deadline inline.
func (f *udpFlow) updateTimerLocked() {
	if f.deadline.IsZero() {
		if f.wake != nil {
			f.wake.Stop()
		}
	} else if f.wake == nil {
		f.wake = time.AfterFunc(time.Until(f.deadline), f.wakeReaders)
	} else {
		f.wake.Reset(time.Until(f.deadline))
	}
}

// A stale callback can only wake readers, which recheck the current deadline.
func (f *udpFlow) wakeReaders() {
	f.mux.mu.Lock()
	f.ready.Broadcast()
	f.mux.mu.Unlock()
}

func (f *udpFlow) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	p, addr, err := f.WaitReadPacket()
	if err != nil {
		return addr, err
	}
	defer p.Release()
	if b.FreeLen() < p.Len() {
		return M.Socksaddr{}, io.ErrShortBuffer
	}
	_, err = b.Write(p.Bytes())
	return addr, err
}

func (f *udpFlow) WritePacket(b *buf.Buffer, source M.Socksaddr) error {
	f.mux.mu.Lock()
	if f.mux.flows[f.pair] != f {
		f.mux.mu.Unlock()
		b.Release()
		return net.ErrClosed
	}
	f.lastActive = time.Now()
	f.mux.mu.Unlock()
	if err := f.mux.stream.validateEndpoint(source); err != nil {
		b.Release()
		return err
	}
	return f.mux.stream.writeDatagram(b, encodeEndpoint(source), f.pair.client, replyHeader, needsIPv6Flag(source))
}

func (f *udpFlow) LocalAddr() net.Addr { return f.mux.stream.LocalAddr() }
func (f *udpFlow) FrontHeadroom() int  { return replyHeader }
func (f *udpFlow) SetReadDeadline(t time.Time) error {
	f.mux.mu.Lock()
	defer f.mux.mu.Unlock()
	if f.mux.flows[f.pair] != f {
		return net.ErrClosed
	}
	f.deadline = t
	if f.waiters > 0 {
		f.updateTimerLocked()
	}
	return nil
}

func (f *udpFlow) SetWriteDeadline(time.Time) error { return os.ErrInvalid }
func (f *udpFlow) SetDeadline(time.Time) error      { return os.ErrInvalid }
