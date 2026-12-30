package trusttunnel

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/trusttunnel"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"golang.org/x/sync/singleflight"
)

type tcpCongestionDialer struct {
	N.Dialer
	congestionControl string
}

func (d tcpCongestionDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	if N.NetworkName(network) == N.NetworkTCP && d.congestionControl != "" {
		trusttunnel.SetTCPCongestionControl(conn, d.congestionControl)
	}
	return conn, nil
}

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.TrustTunnelOutboundOptions](registry, C.TypeTrustTunnel, NewOutbound)
}

var (
	_ adapter.Outbound                = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger    logger.ContextLogger
	dnsRouter adapter.DNSRouter
	client    *trusttunnel.MultiplexClient
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TrustTunnelOutboundOptions) (adapter.Outbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	if options.QUIC && (options.TLS.KernelTx || options.TLS.KernelRx) {
		return nil, E.New("kernel_tx/kernel_rx are not supported on QUIC")
	}
	if err := checkCWND(logger, options.CWND, options.QUIC); err != nil {
		return nil, err
	}
	if err := validateUDPPadding(options.UDPPadding); err != nil {
		return nil, err
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	if options.CongestionController != "" {
		outboundDialer = tcpCongestionDialer{
			Dialer:            outboundDialer,
			congestionControl: options.CongestionController,
		}
	}
	serverAddr := options.ServerOptions.Build()
	networkList := options.Network.Build()
	tlsConfig, err := tls.NewClient(ctx, logger, options.Server, common.PtrValueOrDefault(options.TLS))
	if err != nil {
		return nil, err
	}
	udpPaddingMin, udpPaddingMax := paddingRange(options.UDPPadding)
	clientOpts := trusttunnel.ClientOptions{
		Dialer:                  outboundDialer,
		TLSConfig:               tlsConfig,
		Server:                  serverAddr,
		Username:                options.Username,
		Password:                options.Password,
		QUIC:                    options.QUIC,
		DisablePathMTUDiscovery: options.DisablePathMTUDiscovery,
		IdleTimeout:             options.IdleTimeout.Build(),
		KeepAlivePeriod:         options.KeepAlivePeriod.Build(),
		CongestionControl:       options.CongestionController,
		CWND:                    options.CWND,
		HealthCheck:             options.HealthCheck,
		UDPPaddingMin:           udpPaddingMin,
		UDPPaddingMax:           udpPaddingMax,
		UserAgent:               options.UserAgent,
	}
	// Keep one reusable session unless pooling is explicitly enabled.
	clientOpts.MaxConnections = 1
	if mux := options.Multiplex; mux != nil && mux.Enabled {
		clientOpts.MaxConnections = mux.MaxConnections
		clientOpts.MinStreams = mux.MinStreams
		clientOpts.MaxStreams = mux.MaxStreams
	}
	client, err := trusttunnel.NewMultiplexClient(ctx, clientOpts)
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(C.TypeTrustTunnel, tag, networkList, options.DialerOptions),
		logger:    logger,
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		client:    client,
	}, nil
}

// Prefer legacy-compatible DNS results until the peer confirms support for ::/96.
func (h *Outbound) resolveDestination(ctx context.Context, destination M.Socksaddr) (M.Socksaddr, error) {
	if destination.IsIP() || !destination.IsDomain() {
		return destination, trusttunnel.ValidateUDPAddress(destination)
	}
	if h.dnsRouter == nil {
		return M.Socksaddr{}, E.New("dns router not available to resolve ", destination.Fqdn)
	}
	addresses, err := h.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
	if err != nil {
		return M.Socksaddr{}, E.Cause(err, "resolve ", destination.Fqdn)
	}
	if len(addresses) == 0 {
		return M.Socksaddr{}, E.New("no address resolved for ", destination.Fqdn)
	}
	var extended M.Socksaddr
	for _, address := range addresses {
		resolved := M.Socksaddr{Addr: address, Port: destination.Port}
		if err = trusttunnel.ValidateUDPEndpoint(resolved); err == nil {
			return resolved, nil
		}
		if !extended.IsIP() && trusttunnel.ValidateUDPAddress(resolved) == nil {
			extended = resolved
		}
	}
	if extended.IsIP() {
		return extended, nil
	}
	return M.Socksaddr{}, E.Cause(err, "resolve ", destination.Fqdn)
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.client.Dial(ctx, destination.String())
	case N.NetworkUDP:
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		resolved, err := h.resolveDestination(ctx, destination)
		if err != nil {
			return nil, err
		}
		return h.client.DialPacket(ctx, resolved)
	default:
		return nil, E.New("unsupported network: ", network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	conn, streamCtx, err := h.client.ListenPacketWithContext(ctx)
	if err != nil {
		return nil, err
	}
	// Keep DNS routing metadata while the stream owns cancellation.
	if metadata := adapter.ContextFrom(ctx); metadata != nil {
		streamCtx = adapter.WithContext(streamCtx, metadata)
	}
	if tag, ok := adapter.DNSTransportTagFromContext(ctx); ok {
		streamCtx = adapter.ContextWithDNSTransportTag(streamCtx, tag)
	}
	return &resolvingPacketConn{NetPacketConn: conn, outbound: h, ctx: streamCtx}, nil
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	h.client.SetKeepIdleConnections(keep)
}

func (h *Outbound) CloseIdleConnections() {
	h.client.CloseIdleConnections()
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.client.Reset()
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(h.client.Close)
	return nil
}

var (
	_ N.NetPacketConn = (*resolvingPacketConn)(nil)
)

// A TUN packet connection can change its destination on every write.
type resolvingPacketConn struct {
	N.NetPacketConn
	outbound *Outbound
	ctx      context.Context
	lookups  singleflight.Group
}

func (c *resolvingPacketConn) Upstream() any { return c.NetPacketConn }

func (c *resolvingPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if destination.IsIP() {
		return c.NetPacketConn.WritePacket(buffer, destination)
	}
	if destination.Port == 0 || !destination.IsDomain() {
		buffer.Release()
		return net.InvalidAddrError("invalid UDP destination")
	}
	// Share only concurrent lookups on this socket. The DNS router owns TTLs
	// and routing policy. Each writer keeps its own destination port.
	result, err, _ := c.lookups.Do(destination.Fqdn, func() (any, error) {
		if c.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		ctx, cancel := context.WithTimeout(c.ctx, C.TCPTimeout)
		defer cancel()
		return c.outbound.resolveDestination(ctx, destination)
	})
	if c.ctx.Err() != nil {
		buffer.Release()
		return net.ErrClosed
	}
	if err != nil {
		buffer.Release()
		return err
	}
	resolved := result.(M.Socksaddr)
	resolved.Port = destination.Port
	return c.NetPacketConn.WritePacket(buffer, resolved)
}

func (c *resolvingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	dst, err := trusttunnel.UDPDestination(addr)
	if err != nil {
		return 0, err
	}
	if err := c.WritePacket(buf.As(p), dst); err != nil {
		return 0, err
	}
	return len(p), nil
}
