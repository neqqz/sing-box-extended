package obfs

import (
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	N "github.com/sagernet/sing/common/network"
)

const (
	DefaultJitterPackets   = 5
	maxJitterPeers         = 4096
	jitterPeerTTL          = time.Minute
	maxPendingJitterWrites = 256
)

// NewJitterConn возвращает net.Conn с задержками на первых packets пакетах.
// Если maxMS <= 0, возвращает исходный conn без обёртки.
func NewJitterConn(conn net.Conn, minMS, maxMS, packets int) net.Conn {
	if maxMS <= 0 || conn == nil {
		return conn
	}
	if minMS < 0 {
		minMS = 0
	}
	if minMS > maxMS {
		minMS, maxMS = maxMS, minMS
	}
	if packets == 0 {
		packets = DefaultJitterPackets
	}
	return &jitterConn{
		Conn:    conn,
		minMS:   minMS,
		maxMS:   maxMS,
		packets: packets,
	}
}

type jitterConn struct {
	net.Conn
	minMS   int
	maxMS   int
	packets int
	count   atomic.Int64
}

func (c *jitterConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return c.Conn.Write(b)
	}
	if c.packets < 0 {
		sleepJitter(c.minMS, c.maxMS)
	} else if c.count.Load() < int64(c.packets) {
		if int(c.count.Add(1)) <= c.packets {
			sleepJitter(c.minMS, c.maxMS)
		}
	}
	return c.Conn.Write(b)
}

func (c *jitterConn) CloseWrite() error {
	return N.CloseWrite(c.Conn)
}

func (c *jitterConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.Conn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, syscall.EINVAL
}

func (c *jitterConn) Upstream() any {
	return c.Conn
}

// NewJitterPacketConn возвращает net.PacketConn с задержками на первых packets датаграммах
// для каждого адреса назначения (per-peer), чтобы серверный QUIC-сокет не отключал
// джиттер навсегда после первых packets пакетов первого клиента.
// Если maxMS <= 0, возвращает исходный conn без обёртки (сохраняя OOB/ECN/GSO в quic-go).
func NewJitterPacketConn(conn net.PacketConn, minMS, maxMS, packets int) net.PacketConn {
	if maxMS <= 0 || conn == nil {
		return conn
	}
	if minMS < 0 {
		minMS = 0
	}
	if minMS > maxMS {
		minMS, maxMS = maxMS, minMS
	}
	if packets == 0 {
		packets = DefaultJitterPackets
	}
	return &jitterPacketConn{
		PacketConn: conn,
		minMS:      minMS,
		maxMS:      maxMS,
		packets:    packets,
		peers:      make(map[netip.AddrPort]jitterPeerState),
		delaySem:   make(chan struct{}, maxPendingJitterWrites),
	}
}

type jitterPeerState struct {
	count    int
	lastSeen time.Time
}

type jitterPacketConn struct {
	net.PacketConn
	minMS    int
	maxMS    int
	packets  int
	mtx      sync.Mutex
	peers    map[netip.AddrPort]jitterPeerState
	delaySem chan struct{}
	closed   atomic.Bool
}

func (c *jitterPacketConn) shouldJitter(addr net.Addr) bool {
	if c.packets < 0 {
		return true
	}
	var key netip.AddrPort
	switch a := addr.(type) {
	case *net.UDPAddr:
		key = a.AddrPort()
	default:
		if addr != nil {
			key, _ = netip.ParseAddrPort(addr.String())
		}
	}
	now := time.Now()
	c.mtx.Lock()
	defer c.mtx.Unlock()
	if st, ok := c.peers[key]; ok {
		st.lastSeen = now
		if st.count >= c.packets {
			c.peers[key] = st
			return false
		}
		st.count++
		c.peers[key] = st
		return true
	}
	if len(c.peers) >= maxJitterPeers {
		// Evict only stale entries so spoofed traffic cannot reset active peers.
		for k, st := range c.peers {
			if now.Sub(st.lastSeen) >= jitterPeerTTL {
				delete(c.peers, k)
			}
		}
		if len(c.peers) >= maxJitterPeers {
			return false
		}
	}
	c.peers[key] = jitterPeerState{count: 1, lastSeen: now}
	return true
}

func (c *jitterPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.shouldJitter(addr) {
		if ms := pickJitterMS(c.minMS, c.maxMS); ms > 0 {
			// Dispatch delayed write asynchronously so one new/spoofed peer never
			// stalls quic-go's writer loop for all active clients on the socket.
			select {
			case c.delaySem <- struct{}{}:
				payload := make([]byte, len(p))
				copy(payload, p)
				time.AfterFunc(time.Duration(ms)*time.Millisecond, func() {
					defer func() { <-c.delaySem }()
					if c.closed.Load() {
						return
					}
					_, _ = c.PacketConn.WriteTo(payload, addr)
				})
				return len(p), nil
			default:
				// Pending delay queue is full; send immediately without blocking.
			}
		}
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *jitterPacketConn) Close() error {
	c.closed.Store(true)
	return c.PacketConn.Close()
}

func (c *jitterPacketConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.PacketConn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, syscall.EINVAL
}

func (c *jitterPacketConn) Upstream() any {
	return c.PacketConn
}

func pickJitterMS(minMS, maxMS int) int {
	span := maxMS - minMS
	if span > 0 {
		return minMS + rand.IntN(span+1)
	}
	return minMS
}

func sleepJitter(minMS, maxMS int) {
	if ms := pickJitterMS(minMS, maxMS); ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
}
