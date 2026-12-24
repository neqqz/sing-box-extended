package trusttunnel

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestCheckSNICaseInsensitive(t *testing.T) {
	allowed := []string{"Example.COM", "api.test.org"}
	if !checkSNI(allowed, "example.com") {
		t.Fatal("expected case-insensitive match")
	}
	if !checkSNI(allowed, "API.TEST.ORG") {
		t.Fatal("expected case-insensitive match")
	}
	if checkSNI(allowed, "evil.example.com") {
		t.Fatal("expected mismatch for different host")
	}
	if !checkSNI(nil, "anything.example") {
		t.Fatal("expected empty allowed list to allow all")
	}
}

func TestNewInboundRejectsInvalidPrefixLen(t *testing.T) {
	for _, badLen := range []int{-1, 33} {
		_, err := NewInbound(context.Background(), nil, nil, "tt-in", option.TrustTunnelInboundOptions{
			InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{
				TLS: &option.InboundTLSOptions{Enabled: true},
			},
			ClientRandomPrefixLen: badLen,
		})
		if err == nil {
			t.Fatalf("expected error for client_random_prefix_len=%d", badLen)
		}
	}
}
