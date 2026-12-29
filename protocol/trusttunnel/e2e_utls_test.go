//go:build with_utls

package trusttunnel

import "testing"

func TestTrustTunnelLoopbackUTLS(t *testing.T) {
	testLoopback(t, true)
}
