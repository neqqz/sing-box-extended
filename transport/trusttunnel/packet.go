package trusttunnel

import (
	"encoding/binary"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/rw"
)

const (
	// Both sides must opt in on this CONNECT stream. The top bit of the
	// length marks a zero-prefixed IPv6 target (request) or source (reply).
	// IPv4 and all unambiguous addresses retain the original _udp2 framing.
	udpFamilyHeader        = "TrustTunnel-UDP-Family"
	udpIPv6Flag     uint32 = 1 << 31
	replyHeader            = 4 + 2*18
	requestHeader          = replyHeader + 1 // app name length

	// Rust's http_udp_codec counts the fixed header and app name both
	// in total_length and as deductions from its UDP payload limit.
	maxRequestPayload = (1 << 16) - 20 - 8 - 2*(requestHeader-4)
)

var (
	_ N.NetPacketConn    = (*clientPacketConn)(nil)
	_ N.PacketReadWaiter = (*udpFlow)(nil)
)

type clientPacketConn struct {
	*httpConn
	peer       netip.AddrPort // Set before publishing a connected UDP socket.
	readMtx    sync.Mutex
	header     [replyHeader]byte
	paddingMin int
	paddingMax int
}

type boundPacketConn struct {
	*clientPacketConn
	destination    [18]byte
	destinationErr error
	ipv6           bool
}

func newBoundPacketConn(conn *clientPacketConn, dst M.Socksaddr) *boundPacketConn {
	u := &boundPacketConn{clientPacketConn: conn, destinationErr: conn.validateEndpoint(dst)}
	if u.destinationErr == nil {
		conn.peer = netip.AddrPortFrom(dst.Addr.Unmap(), dst.Port)
		u.destination = encodeEndpoint(dst)
		u.ipv6 = needsIPv6Flag(dst)
	}
	return u
}

func (u *boundPacketConn) Read(p []byte) (int, error) {
	b := buf.With(p)
	if _, err := u.ReadPacket(b); err != nil {
		return 0, err
	}
	return b.Len(), nil
}

func (u *boundPacketConn) Write(p []byte) (int, error) {
	if u.destinationErr != nil {
		return 0, u.destinationErr
	}
	if err := u.writePacket(buf.As(p), u.destination, u.ipv6); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (u *clientPacketConn) FrontHeadroom() int { return requestHeader + u.paddingMax }

func decodeEndpoint(b []byte) M.Socksaddr {
	return M.Socksaddr{Addr: parse16BytesIP([16]byte(b)).Unmap(), Port: binary.BigEndian.Uint16(b[16:])}
}

func needsIPv6Flag(addr M.Socksaddr) bool {
	ip := addr.Addr.Unmap()
	return ip.Is6() && [12]byte(ip.AsSlice()) == [12]byte{}
}

// ValidateUDPAddress checks constraints shared by both wire formats.
func ValidateUDPAddress(addr M.Socksaddr) error {
	if addr.Port == 0 || !addr.IsIP() || addr.Addr.Zone() != "" || addr.Addr.Is6() && addr.Addr.IsUnspecified() {
		return net.InvalidAddrError("invalid TrustTunnel UDP address: " + addr.String())
	}
	return nil
}

// ValidateUDPEndpoint checks compatibility with the original _udp2 format.
func ValidateUDPEndpoint(addr M.Socksaddr) error {
	if err := ValidateUDPAddress(addr); err != nil {
		return err
	}
	if needsIPv6Flag(addr) {
		return net.InvalidAddrError("peer does not support TrustTunnel UDP address " + addr.String())
	}
	return nil
}

func (h *httpConn) validateEndpoint(addr M.Socksaddr) error {
	if h.udpIPv6 {
		return ValidateUDPAddress(addr)
	}
	return ValidateUDPEndpoint(addr)
}

func packetEndpoint(header []byte, offset int) M.Socksaddr {
	b := header[offset : offset+18]
	if header[0]&0x80 != 0 {
		return M.Socksaddr{Addr: netip.AddrFrom16([16]byte(b)), Port: binary.BigEndian.Uint16(b[16:])}
	}
	return decodeEndpoint(b)
}

func encodeEndpoint(addr M.Socksaddr) (out [18]byte) {
	ip := buildPaddingIP(addr.Addr.Unmap())
	copy(out[:], ip[:])
	binary.BigEndian.PutUint16(out[16:], addr.Port)
	return
}

func payloadSize(header []byte, appLen int, negotiated bool) (int, error) {
	// Both lengths exclude the four-byte length field.
	length := binary.BigEndian.Uint32(header)
	if length&udpIPv6Flag != 0 {
		offset := 4
		if len(header) == requestHeader {
			offset = 22
		}
		addr := packetEndpoint(header, offset)
		if !negotiated || !needsIPv6Flag(addr) || addr.Addr.IsUnspecified() {
			return 0, E.New("invalid TrustTunnel UDP IPv6 flag")
		}
		length &^= udpIPv6Flag
	}
	overhead := uint32(len(header) - 4 + appLen)
	if length < overhead || length > overhead+math.MaxUint16 {
		return 0, E.New("invalid trusttunnel packet length: ", length)
	}
	return int(length - overhead), nil
}

func (u *clientPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	u.readMtx.Lock()
	defer u.readMtx.Unlock()
	h := u.header[:]
	for {
		if u.closed.Load() {
			return M.Socksaddr{}, net.ErrClosed
		}
		if _, err := io.ReadFull(u.body, h); err != nil {
			return M.Socksaddr{}, err
		}
		size, err := payloadSize(h, 0, u.udpIPv6)
		if err != nil {
			return M.Socksaddr{}, err
		}
		// Compare decoded addresses so ::1 and 0.0.0.1 remain distinct.
		source := packetEndpoint(h, 4)
		foreign := u.peer.IsValid() && source.AddrPort() != u.peer
		if foreign || buffer.FreeLen() < size {
			if err := rw.SkipN(u.body, size); err != nil {
				return M.Socksaddr{}, err
			}
			if foreign {
				continue
			}
			return M.Socksaddr{}, io.ErrShortBuffer
		}
		_, err = buffer.ReadFullFrom(u.body, size)
		if err == nil {
			u.client.recordRead()
		}
		return source, err
	}
}

func (u *clientPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	b := buf.With(p)
	addr, err := u.ReadPacket(b)
	if err != nil {
		return 0, nil, err
	}
	return b.Len(), addr.UDPAddr(), nil
}

// UDPDestination validates the port before narrowing to uint16. A local
// interface zone cannot be carried across the tunnel.
func UDPDestination(addr net.Addr) (M.Socksaddr, error) {
	var dst M.Socksaddr
	switch a := addr.(type) {
	case *net.UDPAddr:
		if a == nil || a.Port < 1 || a.Port > math.MaxUint16 || a.Zone != "" {
			return dst, net.InvalidAddrError("invalid or scoped UDP destination")
		}
		dst = M.SocksaddrFromNetIP(a.AddrPort()).Unwrap()
	case M.Socksaddr:
		dst = a
	case nil:
		return dst, net.InvalidAddrError("missing UDP destination")
	default:
		host, port, err := net.SplitHostPort(a.String())
		if err != nil {
			return dst, err
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return dst, err
		}
		dst = M.ParseSocksaddrHostPort(host, uint16(n))
	}
	if !dst.IsValid() || dst.Port == 0 || dst.Addr.Zone() != "" {
		return M.Socksaddr{}, net.InvalidAddrError("invalid or scoped UDP destination")
	}
	return dst, nil
}

func (u *clientPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	dst, err := UDPDestination(addr)
	if err != nil {
		return 0, err
	}
	if err := u.WritePacket(buf.As(p), dst); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (u *clientPacketConn) WritePacket(b *buf.Buffer, dst M.Socksaddr) error {
	if err := u.validateEndpoint(dst); err != nil {
		b.Release()
		return err
	}
	if u.peer.IsValid() && netip.AddrPortFrom(dst.Addr.Unmap(), dst.Port) != u.peer {
		b.Release()
		return net.ErrWriteToConnected
	}
	return u.writePacket(b, encodeEndpoint(dst), needsIPv6Flag(dst))
}

func (u *clientPacketConn) writePacket(b *buf.Buffer, dst [18]byte, ipv6 bool) error {
	if b.Len() > maxRequestPayload-2*u.paddingMin {
		b.Release()
		return E.New("UDP payload too large for TrustTunnel request")
	}
	maxPad := min(u.paddingMax, MaxUDPPadding, (maxRequestPayload-b.Len())/2)
	pad := randomUDPPaddingLength(u.paddingMin, maxPad)
	return u.writeDatagram(b, [18]byte{}, dst, requestHeader+pad, ipv6)
}

// Send a whole datagram in one Write, including when WriteTo supplies no
// headroom. This also keeps concurrent frames atomic on the HTTP stream.
func (h *httpConn) writeDatagram(b *buf.Buffer, src, dst [18]byte, headerLen int, ipv6 bool) error {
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
	length := uint32(len(frame) - 4)
	if ipv6 {
		length |= udpIPv6Flag
	}
	binary.BigEndian.PutUint32(frame, length)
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
func readDatagram(r io.Reader, h *[requestHeader]byte, negotiated bool) (udpPair, *buf.Buffer, error) {
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return udpPair{}, nil, err
	}
	appLen := int(h[40])
	size, err := payloadSize(h[:], appLen, negotiated)
	if err != nil {
		return udpPair{}, nil, err
	}
	pair := udpPair{client: [18]byte(h[4:22]), target: packetEndpoint(h[:], 22)}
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
