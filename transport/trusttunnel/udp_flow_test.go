package trusttunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// Build frames independently of the Go client, which sends a zero source.
func TestUDPReorderedReplies(t *testing.T) {
	var request, replies bytes.Buffer
	clients := [][18]byte{
		{12: 192, 0, 2, 1, 0x12, 0x34},
		{12: 192, 0, 2, 1, 0x12, 0x35},
		{0: 0x20, 1, 0xd, 0xb8, 15: 1, 0x12, 0x34},
		{},
	}
	target := [18]byte{12: 198, 51, 100, 2, 0, 53}
	for i, client := range clients {
		request.Write([]byte{0, 0, 0, 41})
		request.Write(client[:])
		request.Write(target[:])
		request.Write([]byte{2, 't', 't', byte(i), 42})
	}
	stream := &httpConn{writer: &replies}
	mux := &udpMux{stream: stream, flows: make(map[udpPair]*udpFlow)}
	defer mux.close()
	var flows []*udpFlow
	for i := range clients {
		pair, packet, err := readDatagram(&request, new([requestHeader]byte), false)
		if err != nil {
			t.Fatal(err)
		}
		flow := mux.enqueue(pair, packet)
		if flow == nil {
			t.Fatalf("flow %d was merged", i)
		}
		flows = append(flows, flow)
	}
	for i := len(flows) - 1; i >= 0; i-- {
		packet := buf.With(make([]byte, 42))
		if i%2 == 0 {
			packet.Resize(40, 0)
		}
		addr, err := flows[i].ReadPacket(packet)
		if err != nil || addr != M.ParseSocksaddr("198.51.100.2:53") || !bytes.Equal(packet.Bytes(), []byte{byte(i), 42}) {
			t.Fatalf("read %d: %v %x %v", i, addr, packet.Bytes(), err)
		}
		if err := flows[i].WritePacket(packet, addr); err != nil {
			t.Fatal(err)
		}
		raw := replies.Next(42)
		if len(raw) != 42 || binary.BigEndian.Uint32(raw) != 38 || !bytes.Equal(raw[4:22], target[:]) || !bytes.Equal(raw[22:40], clients[i][:]) || !bytes.Equal(raw[40:], []byte{byte(i), 42}) {
			t.Fatalf("reply %d: %x", i, raw)
		}
		if err := flows[i].Close(); err != nil {
			t.Fatal(err)
		}
	}
	if mux.queued != 0 || len(mux.flows) != 0 || replies.Len() != 0 {
		t.Fatal("unexpected pending data or flows")
	}
}

func TestUDPFlowLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mux := &udpMux{flows: make(map[udpPair]*udpFlow)}
		defer mux.close()
		a := udpPair{target: M.ParseSocksaddr("192.0.2.1:53")}
		b := udpPair{target: M.ParseSocksaddr("192.0.2.1:443")}
		first := mux.enqueue(a, buf.As([]byte("hello")))
		second := mux.enqueue(b, buf.As([]byte("other")))
		if first == nil || second == nil {
			t.Fatal("different destinations must not share a flow")
		}
		time.Sleep(udpFlowTimeout / 2)
		if mux.enqueue(b, buf.As([]byte("again"))) != nil {
			t.Fatal("unexpected new flow")
		}
		time.Sleep(udpFlowTimeout/2 + time.Second)
		synctest.Wait()
		packet := buf.With(make([]byte, 5))
		if _, err := first.ReadPacket(packet); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("idle read: %v", err)
		}
		if _, err := second.ReadPacket(packet); err != nil || string(packet.Bytes()) != "other" {
			t.Fatalf("active read: %v", err)
		}
		next := mux.enqueue(a, buf.As([]byte("new")))
		if next == nil || next == first {
			t.Fatal("failed to reopen expired flow")
		}
		_ = first.Close()
		packet.Reset()
		if _, err := next.ReadPacket(packet); err != nil || string(packet.Bytes()) != "new" {
			t.Fatalf("replacement read: %v", err)
		}
		_ = next.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := next.ReadPacket(packet); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("deadline: %v", err)
		}
		mux.close()
		if mux.queued != 0 {
			t.Fatal("queue not drained")
		}
	})
}

func TestUDPFlowQueueIsolation(t *testing.T) {
	mux := &udpMux{flows: make(map[udpPair]*udpFlow)}
	defer mux.close()
	a := udpPair{target: M.ParseSocksaddr("192.0.2.1:53")}
	b := udpPair{target: M.ParseSocksaddr("192.0.2.1:54")}
	mux.enqueue(a, buf.As([]byte{1}))
	for range maxFlowPackets {
		mux.enqueue(a, buf.As([]byte{2}))
	}
	packet := buf.NewSize(1200)
	packet.Extend(1200)
	active := mux.enqueue(b, packet)
	if active == nil {
		t.Fatal("full queue blocked another destination")
	}
	received, dst, err := active.WaitReadPacket()
	if err != nil {
		t.Fatal(err)
	}
	defer received.Release()
	if received != packet || dst != b.target {
		t.Fatal("packet was copied or delivered to the wrong destination")
	}
	mux.close()
	if mux.queued != 0 {
		t.Fatal("queue was not drained")
	}
}

func TestUDPIdleTimerReuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mux := &udpMux{flows: make(map[udpPair]*udpFlow)}
		defer mux.close()
		a := udpPair{target: M.ParseSocksaddr("192.0.2.1:53")}
		b := udpPair{target: M.ParseSocksaddr("192.0.2.1:443")}
		first := mux.enqueue(a, buf.As(nil))
		timer := mux.timer
		time.Sleep(udpFlowTimeout / 2)
		first.Close()
		mux.enqueue(a, buf.As(nil))
		mux.enqueue(b, buf.As(nil))
		if timer == nil || timer != mux.timer {
			t.Fatal("expected one timer per stream")
		}
		expectFlows := func(want int) {
			t.Helper()
			synctest.Wait()
			mux.mu.Lock()
			defer mux.mu.Unlock()
			if len(mux.flows) != want {
				t.Fatalf("got %d flows, want %d", len(mux.flows), want)
			}
		}
		time.Sleep(udpFlowTimeout/2 + time.Second)
		expectFlows(2)
		time.Sleep(udpFlowTimeout / 2)
		expectFlows(0)
	})
}

func TestUDPQueueGrowth(t *testing.T) {
	m := &udpMux{flows: make(map[udpPair]*udpFlow)}
	defer m.close()
	pair := udpPair{target: M.ParseSocksaddr("192.0.2.1:53")}
	f := m.enqueue(pair, buf.As([]byte{0}))
	if len(f.packets) != len(f.small) {
		t.Fatal("allocated full queue for a single packet")
	}
	for i := 1; i <= maxFlowPackets; i++ {
		m.enqueue(pair, buf.As([]byte{byte(i)}))
	}
	if m.queued != maxFlowPackets {
		t.Fatal("unexpected queue size")
	}
	for i := range maxFlowPackets {
		p, _, err := f.WaitReadPacket()
		if err != nil {
			t.Fatal(err)
		}
		if p.Bytes()[0] != byte(i) {
			t.Fatalf("out of order at %d", i)
		}
		p.Release()
	}
	if m.queued != 0 {
		t.Fatal("queue not drained")
	}
	f.Close()
	if _, _, err := f.WaitReadPacket(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed queue: %v", err)
	}
}

func TestUDPExpiredReadDeadline(t *testing.T) {
	m := &udpMux{flows: make(map[udpPair]*udpFlow)}
	defer m.close()
	f := m.enqueue(udpPair{}, buf.As([]byte("queued")))
	if err := f.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	for range 16 {
		if _, _, err := f.WaitReadPacket(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("read with expired deadline: %v", err)
		}
	}
	if err := f.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	p, _, err := f.WaitReadPacket()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Release()
	if string(p.Bytes()) != "queued" {
		t.Fatalf("unexpected packet %q", p.Bytes())
	}
	f.Close()
	if err := f.SetReadDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("deadline after close: %v", err)
	}
}

func TestUDPQueueRetainedBytes(t *testing.T) {
	m := &udpMux{flows: make(map[udpPair]*udpFlow)}
	defer m.close()
	packet := buf.NewSize(1025)
	retained := int64(cap(packet.Bytes()))
	packet.Extend(1025)
	packet.Advance(16)
	base := maxUDPQueueBytes - retained
	m.queued = base
	f := m.enqueue(udpPair{}, packet)
	if f == nil || m.queued != maxUDPQueueBytes {
		t.Fatal("queue must charge the entire allocation including padding")
	}
	if m.enqueue(udpPair{client: [18]byte{1}}, buf.NewSize(1)) != nil {
		t.Fatal("accepted packet over byte limit")
	}
	p, _, err := f.WaitReadPacket()
	if err != nil {
		t.Fatal(err)
	}
	p.Release()
	if m.queued != base {
		t.Fatal("read did not restore byte budget")
	}
	m.enqueue(udpPair{}, buf.NewSize(1025))
	m.close()
	if m.queued != base {
		t.Fatal("closing did not restore byte budget")
	}
}

func TestUDPBlockedReaders(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &udpMux{flows: make(map[udpPair]*udpFlow)}
		defer m.close()
		f := m.enqueue(udpPair{}, buf.As(nil))
		f.SetReadDeadline(time.Now().Add(time.Second))
		p, _, err := f.WaitReadPacket()
		if err != nil || f.wake != nil || f.ready != nil {
			t.Fatal("queued read started a waiter", err)
		}
		p.Release()
		done := make(chan error, 3)
		read := func() {
			p, _, err := f.WaitReadPacket()
			if p != nil {
				p.Release()
			}
			done <- err
		}
		for range 3 {
			go read()
		}
		synctest.Wait()
		f.SetReadDeadline(time.Time{})
		time.Sleep(2 * time.Second)
		m.enqueue(udpPair{}, buf.As(nil))
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		f.SetReadDeadline(time.Now().Add(time.Second))
		for range 2 {
			if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
		}
		f.SetReadDeadline(time.Time{})
		go read()
		synctest.Wait()
		f.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	})
}

func TestUDPQueueWrappedGrowth(t *testing.T) {
	m := &udpMux{flows: make(map[udpPair]*udpFlow)}
	defer m.close()
	f := m.enqueue(udpPair{}, buf.As([]byte{0}))
	read := func(i int) {
		p, _, err := f.WaitReadPacket()
		if err != nil || p.Bytes()[0] != byte(i) {
			t.Fatalf("out of order at %d: %v", i, err)
		}
		p.Release()
	}
	read(0)
	for i := 1; i <= maxFlowPackets; i++ {
		m.enqueue(udpPair{}, buf.As([]byte{byte(i)}))
	}
	for i := 1; i <= maxFlowPackets; i++ {
		read(i)
	}
}
