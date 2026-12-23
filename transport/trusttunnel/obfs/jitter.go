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
	DefaultJitterPackets = 5
	maxJitterPeers       = 4096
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
	} else if c.count.Load() <= int64(c.packets) {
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
		peers:      make(map[netip.AddrPort]int),
	}
}

type jitterPacketConn struct {
	net.PacketConn
	minMS   int
	maxMS   int
	packets int
	mtx     sync.Mutex
	peers   map[netip.AddrPort]int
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
	c.mtx.Lock()
	defer c.mtx.Unlock()
	if n, ok := c.peers[key]; ok {
		if n >= c.packets {
			return false
		}
		c.peers[key] = n + 1
		return true
	}
	if len(c.peers) >= maxJitterPeers {
		clear(c.peers)
	}
	c.peers[key] = 1
	return true
}

func (c *jitterPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.shouldJitter(addr) {
		sleepJitter(c.minMS, c.maxMS)
	}
	return c.PacketConn.WriteTo(p, addr)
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

func sleepJitter(minMS, maxMS int) {
	span := maxMS - minMS
	var ms int
	if span > 0 {
		ms = minMS + rand.IntN(span+1)
	} else {
		ms = minMS
	}
	if ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
}
