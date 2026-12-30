package trusttunnel

import (
	"encoding/binary"
	"io"
	"math"
	"net"
	"sync"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/rw"
)

const (
	replyHeader   = 4 + 2*18
	requestHeader = replyHeader + 1 // app name length
)

var (
	_ N.NetPacketConn    = (*clientPacketConn)(nil)
	_ N.PacketReadWaiter = (*udpFlow)(nil)
)

type clientPacketConn struct {
	*httpConn
	readMtx    sync.Mutex
	header     [replyHeader]byte
	paddingMin int
	paddingMax int
}

type boundPacketConn struct {
	*clientPacketConn
	destination    [18]byte
	destinationErr error
}

func newBoundPacketConn(conn *clientPacketConn, dst M.Socksaddr) *boundPacketConn {
	u := &boundPacketConn{clientPacketConn: conn, destinationErr: ValidateUDPEndpoint(dst)}
	if u.destinationErr == nil {
		u.destination = encodeEndpoint(dst)
	}
	return u
}

func (u *boundPacketConn) Read(p []byte) (int, error) {
	b := buf.With(p)
	if _, err := u.readPacket(b, false); err != nil {
		return 0, err
	}
	return b.Len(), nil
}

func (u *boundPacketConn) Write(p []byte) (int, error) {
	if u.destinationErr != nil {
		return 0, u.destinationErr
	}
	if err := u.writePacket(buf.As(p), u.destination); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (u *clientPacketConn) FrontHeadroom() int { return requestHeader + u.paddingMax }

func decodeEndpoint(b []byte) M.Socksaddr {
	return M.Socksaddr{Addr: parse16BytesIP([16]byte(b)).Unmap(), Port: binary.BigEndian.Uint16(b[16:])}
}

// ValidateUDPEndpoint rejects addresses that cannot round-trip on _udp2.
// A zero prefix of 96 bits denotes IPv4, so ::1 would become 0.0.0.1.
func ValidateUDPEndpoint(addr M.Socksaddr) error {
	if !addr.IsIP() {
		return net.InvalidAddrError("UDP endpoint must be an IP address")
	}
	ip := addr.Addr.Unmap()
	if ip.Is6() && parse16BytesIP(ip.As16()) != ip {
		return net.InvalidAddrError("cannot represent UDP endpoint in TrustTunnel: " + ip.String())
	}
	return nil
}

func encodeEndpoint(addr M.Socksaddr) (out [18]byte) {
	ip := buildPaddingIP(addr.Addr.Unmap())
	copy(out[:], ip[:])
	binary.BigEndian.PutUint16(out[16:], addr.Port)
	return
}

func payloadSize(header []byte, appLen int) (int, error) {
	// Both lengths exclude the four-byte length field.
	length := binary.BigEndian.Uint32(header)
	overhead := uint32(len(header) - 4 + appLen)
	if length < overhead || length > overhead+math.MaxUint16 {
		return 0, E.New("invalid trusttunnel packet length: ", length)
	}
	return int(length - overhead), nil
}

func (u *clientPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	return u.readPacket(buffer, true)
}

func (u *clientPacketConn) readPacket(buffer *buf.Buffer, wantSource bool) (M.Socksaddr, error) {
	u.readMtx.Lock()
	defer u.readMtx.Unlock()
	if u.closed.Load() {
		return M.Socksaddr{}, net.ErrClosed
	}
	h := u.header[:]
	if _, err := io.ReadFull(u.body, h); err != nil {
		return M.Socksaddr{}, err
	}
	size, err := payloadSize(h, 0)
	if err != nil {
		return M.Socksaddr{}, err
	}
	if buffer.FreeLen() < size {
		if err := rw.SkipN(u.body, size); err != nil {
			return M.Socksaddr{}, err
		}
		return M.Socksaddr{}, io.ErrShortBuffer
	}
	_, err = buffer.ReadFullFrom(u.body, size)
	if err == nil {
		u.client.recordRead()
	}
	if wantSource {
		return decodeEndpoint(h[4:22]), err
	}
	return M.Socksaddr{}, err
}

func (u *clientPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	b := buf.With(p)
	addr, err := u.ReadPacket(b)
	if err != nil {
		return 0, nil, err
	}
	return b.Len(), addr.UDPAddr(), nil
}

func (u *clientPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := u.WritePacket(buf.As(p), M.SocksaddrFromNet(addr)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (u *clientPacketConn) WritePacket(b *buf.Buffer, dst M.Socksaddr) error {
	if err := ValidateUDPEndpoint(dst); err != nil {
		b.Release()
		return err
	}
	return u.writePacket(b, encodeEndpoint(dst))
}

func (u *clientPacketConn) writePacket(b *buf.Buffer, dst [18]byte) error {
	pad := min(randomUDPPaddingLength(u.paddingMin, u.paddingMax), MaxUDPPadding)
	return u.writeDatagram(b, [18]byte{}, dst, requestHeader+pad)
}

// Send a whole datagram in one Write, including when WriteTo supplies no
// headroom. This also keeps concurrent frames atomic on the HTTP stream.
func (h *httpConn) writeDatagram(b *buf.Buffer, src, dst [18]byte, headerLen int) error {
	defer b.Release()
	if b.Len() > math.MaxUint16 {
		return E.New("UDP payload too large")
	}
	var frame []byte
	if b.Start() >= headerLen {
		b.ExtendHeader(headerLen)
		frame = b.Bytes()
	} else {
		frame = buf.Get(headerLen + b.Len())
		defer buf.Put(frame)
		copy(frame[headerLen:], b.Bytes())
	}
	binary.BigEndian.PutUint32(frame, uint32(len(frame)-4))
	copy(frame[4:22], src[:])
	copy(frame[22:40], dst[:])
	if headerLen >= requestHeader {
		frame[40] = byte(headerLen - requestHeader)
		fillRandomASCII(frame[requestHeader:headerLen])
	}
	_, err := h.writeFlush(frame)
	return err
}

// Only the stream dispatcher reads requests. Allocate the payload once
// and pass ownership straight to the corresponding flow.
func readDatagram(r io.Reader, h *[requestHeader]byte) (udpPair, *buf.Buffer, error) {
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return udpPair{}, nil, err
	}
	appLen := int(h[40])
	size, err := payloadSize(h[:], appLen)
	if err != nil {
		return udpPair{}, nil, err
	}
	pair := udpPair{client: [18]byte(h[4:22]), target: decodeEndpoint(h[22:40])}
	// Read padding and payload together. The skipped prefix becomes spare
	// headroom for the next writer, without a second scratch buffer.
	packet := buf.NewSize(appLen + size)
	if _, err := packet.ReadFullFrom(r, appLen+size); err != nil {
		packet.Release()
		return udpPair{}, nil, err
	}
	packet.Advance(appLen)
	return pair, packet, nil
}
