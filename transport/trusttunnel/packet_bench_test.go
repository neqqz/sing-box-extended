package trusttunnel

import (
	"bytes"
	"io"
	"strconv"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func BenchmarkDatagramRead(b *testing.B) {
	for _, padding := range []int{0, 32, 255} {
		b.Run(strconv.Itoa(padding), func(b *testing.B) {
			var wire bytes.Buffer
			src := encodeEndpoint(M.ParseSocksaddr("192.0.2.1:53"))
			h := &httpConn{writer: &wire}
			if err := h.writeDatagram(buf.As(make([]byte, 1200)), [18]byte{}, src, requestHeader+padding, false); err != nil {
				b.Fatal(err)
			}
			var header [requestHeader]byte
			var r bytes.Reader
			b.ReportAllocs()
			for b.Loop() {
				r.Reset(wire.Bytes())
				_, p, err := readDatagram(&r, &header, false)
				if err != nil {
					b.Fatal(err)
				}
				p.Release()
			}
		})
	}
}

func BenchmarkFlowQueue(b *testing.B) {
	m := &udpMux{flows: make(map[udpPair]*udpFlow)}
	defer m.close()
	pair := udpPair{target: M.ParseSocksaddr("192.0.2.1:53")}
	p := buf.As(make([]byte, 1200))
	f := m.enqueue(pair, p)
	if _, _, err := f.WaitReadPacket(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		m.enqueue(pair, p)
		if _, _, err := f.WaitReadPacket(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPadding(b *testing.B) {
	for _, size := range []int{8, 32, 255} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			conn := &clientPacketConn{httpConn: &httpConn{writer: io.Discard}, paddingMin: size, paddingMax: size}
			dst := M.ParseSocksaddr("192.0.2.1:53")
			packet := buf.With(make([]byte, requestHeader+size+1200))
			b.ReportAllocs()
			for b.Loop() {
				packet.Resize(requestHeader+size, 1200)
				if err := conn.WritePacket(packet, dst); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkPoolStart(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		c, err := NewMultiplexClient(b.Context(), ClientOptions{MaxConnections: 1})
		if err != nil {
			b.Fatal(err)
		}
		c.Close()
	}
}
