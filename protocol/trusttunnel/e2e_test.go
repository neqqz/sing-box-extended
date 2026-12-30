package trusttunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type echoRouter struct {
	adapter.Router
}

func (r *echoRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	go func() {
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
		if onClose != nil {
			onClose(nil)
		}
	}()
}

func (r *echoRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	go func() {
		defer conn.Close()
		for {
			b := buf.NewPacket()
			dest, err := conn.ReadPacket(b)
			if err != nil {
				b.Release()
				break
			}
			if err := conn.WritePacket(b, dest); err != nil {
				break
			}
		}
		if onClose != nil {
			onClose(nil)
		}
	}()
}

func generateTestCert(t *testing.T, dnsName string) (certPEM, keyPEM []byte, pubKeySHA256 []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	sum := sha256.Sum256(pubDER)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		sum[:]
}

func freeTCPPort(t *testing.T) uint16 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer l.Close()
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

func TestNewOutboundRejectsKernelTLSOnQUIC(t *testing.T) {
	_, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "tt-out", option.TrustTunnelOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 443},
		QUIC:          true,
		OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
			TLS: &option.OutboundTLSOptions{
				Enabled:  true,
				KernelTx: true,
			},
		},
	})
	if err == nil {
		t.Fatal("expected error when kernel_tx=true with quic=true")
	}
}

func TestTrustTunnelLoopbackE2E(t *testing.T) {
	testLoopback(t, false)
}

func testLoopback(t *testing.T, useUTLS bool) {
	const (
		sni    = "tt.example.test"
		secret = "00112233445566778899aabbccddeeff"
		user   = "alice"
		pass   = "s3cr3t"
	)
	certPEM, keyPEM, pubHash := generateTestCert(t, sni)
	port := freeTCPPort(t)
	logger := log.NewNOPFactory().Logger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listenAddr := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
	var prefixes badoption.Listable[string]
	if useUTLS {
		prefixes = badoption.Listable[string]{secret}
	}
	inb, err := NewInbound(ctx, &echoRouter{}, logger, "tt-in", option.TrustTunnelInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     &listenAddr,
			ListenPort: port,
		},
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
			TLS: &option.InboundTLSOptions{
				Enabled:     true,
				Certificate: []string{string(certPEM)},
				Key:         []string{string(keyPEM)},
			},
		},
		Users:                    []option.TrustTunnelUser{{Name: user, Password: pass}},
		Network:                  option.NetworkList(N.NetworkTCP + "\n" + N.NetworkUDP),
		ClientRandomPrefixSecret: prefixes,
		ClientRandomPrefixLen:    8,
		AllowedSNI:               []string{"TT.EXAMPLE.TEST"},
	})
	if err != nil {
		t.Fatalf("NewInbound: %v", err)
	}
	inbScope := adapter.NewScope(ctx, logger)
	defer inbScope.Close()
	if err := inb.Start(adapter.StartStateStart, inbScope); err != nil {
		t.Fatalf("Inbound.Start: %v", err)
	}

	for _, tc := range []struct {
		name string
		quic bool
	}{
		{"h2", false},
		{"quic", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := NewOutbound(ctx, nil, logger, "tt-out-"+tc.name, option.TrustTunnelOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: port,
				},
				Username:        user,
				Password:        pass,
				QUIC:            tc.quic,
				KeepAlivePeriod: badoption.Duration(10 * time.Second),
				UDPPadding:      &option.TrustTunnelPaddingOptions{Min: 4, Max: 12},
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:                    true,
						ServerName:                 sni,
						CertificatePublicKeySHA256: [][]byte{pubHash},
						ClientRandomPrefixSecret:   prefixes,
						ClientRandomPrefixLen:      8,
						UTLS:                       &option.OutboundUTLSOptions{Enabled: useUTLS, Fingerprint: "chrome"},
					},
				},
			})
			if err != nil {
				t.Fatalf("NewOutbound: %v", err)
			}
			outScope := adapter.NewScope(ctx, logger)
			defer outScope.Close()
			if err := out.(*Outbound).Start(adapter.StartStateInitialize, outScope); err != nil {
				t.Fatalf("Outbound.Start: %v", err)
			}

			// TCP echo
			dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
			defer dialCancel()
			conn, err := out.DialContext(dialCtx, N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:9000"))
			if err != nil {
				t.Fatalf("DialContext TCP: %v", err)
			}
			defer conn.Close()
			out.(adapter.IdleConnectionKeeper).CloseIdleConnections()
			want := []byte("hello trusttunnel " + tc.name)
			if _, err := conn.Write(want); err != nil {
				t.Fatalf("TCP Write: %v", err)
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("TCP ReadFull: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("TCP echo = %q, want %q", got, want)
			}

			// UDP echo
			pconn, err := out.ListenPacket(dialCtx, M.ParseSocksaddr("8.8.8.8:53"))
			if err != nil {
				t.Fatalf("ListenPacket UDP: %v", err)
			}
			defer pconn.Close()
			out.(adapter.IdleConnectionKeeper).CloseIdleConnections()
			udpPayload := []byte("udp-echo-" + tc.name)
			udpDest := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
			if _, err := pconn.WriteTo(udpPayload, udpDest); err != nil {
				t.Fatalf("UDP WriteTo: %v", err)
			}
			udpBuf := make([]byte, 256)
			n, addr, err := pconn.ReadFrom(udpBuf)
			if err != nil {
				t.Fatalf("UDP ReadFrom: %v", err)
			}
			if addr.String() != udpDest.String() {
				t.Fatalf("UDP source = %v, want %v", addr, udpDest)
			}
			if !bytes.Equal(udpBuf[:n], udpPayload) {
				t.Fatalf("UDP echo = %q, want %q", udpBuf[:n], udpPayload)
			}
			// These targets share the same 16 address bytes on the legacy wire.
			for _, target := range []string{"[::1]:53", "0.0.0.1:53", "[::1]:53"} {
				dst := M.ParseSocksaddr(target).UDPAddr()
				if _, err := pconn.WriteTo(udpPayload, dst); err != nil {
					t.Fatal(err)
				}
				n, source, err := pconn.ReadFrom(udpBuf)
				if err != nil || source.String() != target || !bytes.Equal(udpBuf[:n], udpPayload) {
					t.Fatalf("target %s, source %v, error %v", target, source, err)
				}
			}
			// A network change retires the old transport even with both streams open.
			out.(adapter.InterfaceUpdateListener).InterfaceUpdated(ctx)
			if _, err := conn.Write(want); err == nil {
				t.Fatal("TCP write succeeded after network change")
			}
			if _, err := pconn.WriteTo(udpPayload, udpDest); err == nil {
				t.Fatal("UDP write succeeded after network change")
			}
			pconn.Close()
			conn.Close()
			if !tc.quic {
				server := inb.(*Inbound)
				until := time.Now().Add(2 * time.Second)
				for {
					server.connsMtx.Lock()
					remaining := len(server.conns)
					server.connsMtx.Unlock()
					if remaining == 0 {
						break
					}
					if time.Now().After(until) {
						t.Fatal("old HTTP/2 socket survived network change")
					}
					time.Sleep(10 * time.Millisecond)
				}
			}

			// A connected UDP socket must work on a fresh session after cleanup.
			for _, peer := range []M.Socksaddr{M.SocksaddrFromNet(udpDest), M.ParseSocksaddr("[::1]:53")} {
				bound, err := out.DialContext(dialCtx, N.NetworkUDP, peer)
				if err != nil {
					t.Fatal(err)
				}
				defer bound.Close()
				if bound.RemoteAddr() != peer {
					t.Fatalf("unexpected UDP peer %v", bound.RemoteAddr())
				}
				if _, err := bound.Write(udpPayload); err != nil {
					t.Fatal(err)
				}
				n, err = bound.Read(udpBuf)
				if err != nil || !bytes.Equal(udpBuf[:n], udpPayload) {
					t.Fatalf("connected UDP echo = %q, %v", udpBuf[:n], err)
				}
			}
			for _, reset := range []bool{false, true} {
				testUDPResolverShutdown(t, out.(*Outbound), reset)
			}
		})
	}
}

type cancelDNSRouter struct {
	adapter.DNSRouter
	calls   atomic.Int32
	started chan struct{}
}

func (r *cancelDNSRouter) Lookup(ctx context.Context, _ string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
	if r.calls.Add(1) != 1 {
		return nil, errors.New("lookup after shutdown")
	}
	close(r.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

func testUDPResolverShutdown(t *testing.T, out *Outbound, reset bool) {
	t.Helper()
	r := &cancelDNSRouter{started: make(chan struct{})}
	out.dnsRouter = r
	dst := M.ParseSocksaddr("example.org:53")
	dial, cancel := context.WithCancel(t.Context())
	pc, err := out.ListenPacket(dial, dst)
	cancel() // Dial cancellation must not end the established stream.
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	done := make(chan error, 1)
	go func() { _, err := pc.WriteTo([]byte("dns"), dst); done <- err }()
	select {
	case <-r.started:
	case <-time.After(2 * time.Second):
		t.Fatal("lookup did not start")
	}
	if reset {
		out.InterfaceUpdated(t.Context())
	} else {
		pc.Close()
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("reset=%v: pending write: %v", reset, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("reset=%v: DNS lookup survived stream shutdown", reset)
	}
	if n, err := pc.WriteTo(nil, dst); n != 0 || !errors.Is(err, net.ErrClosed) || r.calls.Load() != 1 {
		t.Fatalf("reset=%v: closed write: n=%d err=%v lookups=%d", reset, n, err, r.calls.Load())
	}
}
