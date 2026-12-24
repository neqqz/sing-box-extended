package tls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

type noopPrefixLogger struct{}

func (noopPrefixLogger) Info(...any)  {}
func (noopPrefixLogger) Error(...any) {}

func TestParseAndMatchRandomPrefixes(t *testing.T) {
	prefixes, err := ParseRandomPrefixes([]string{"", "aabbcc/ffff00", "0102"})
	if err != nil {
		t.Fatalf("ParseRandomPrefixes: %v", err)
	}
	if len(prefixes) != 2 {
		t.Fatalf("expected 2 prefixes, got %d", len(prefixes))
	}
	var random [32]byte
	random[0], random[1], random[2] = 0xaa, 0xbb, 0xff
	if !MatchAnyRandomPrefix(prefixes, random[:]) {
		t.Fatal("expected masked prefix match")
	}
	random[0], random[1] = 0x01, 0x02
	if !MatchAnyRandomPrefix(prefixes, random[:]) {
		t.Fatal("expected exact prefix match")
	}
	random[0], random[1] = 0xde, 0xad
	if MatchAnyRandomPrefix(prefixes, random[:]) {
		t.Fatal("expected mismatch")
	}
	if _, err := ParseRandomPrefixes([]string{"aabb/ff"}); err == nil {
		t.Fatal("expected error for mismatched mask length")
	}
	if _, err := ParseRandomPrefixes([]string{"not-hex"}); err == nil {
		t.Fatal("expected error for invalid hex")
	}
}

func TestRotatingRandomPrefixBound(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	bindA := []byte{0x00, 0x1d, 0x00, 0x20, 1, 2, 3, 4}
	bindB := []byte{0x00, 0x1d, 0x00, 0x20, 1, 2, 3, 5}

	length := RandomPrefixLenOrDefault(0)
	if length != 8 {
		t.Fatalf("expected default len 8, got %d", length)
	}
	prefix := DeriveRotatingRandomPrefixBound(secret, length, bindA)
	if len(prefix) != length {
		t.Fatalf("expected prefix len %d, got %d", length, len(prefix))
	}
	var random [32]byte
	copy(random[:], prefix)
	if !MatchRotatingRandomPrefixBound([][]byte{secret}, length, random[:], bindA) {
		t.Fatal("expected rotating prefix bound to bindA to match")
	}
	if MatchRotatingRandomPrefixBound([][]byte{secret}, length, random[:], bindB) {
		t.Fatal("expected rotating prefix bound to bindA not to match bindB")
	}
	if bytes.Equal(prefix, DeriveRotatingRandomPrefixBound(secret, length, bindB)) {
		t.Fatal("expected distinct prefixes for different key shares")
	}
}

func TestRandomPrefixReloader(t *testing.T) {
	dir := t.TempDir()
	prefixFile := filepath.Join(dir, "prefixes.txt")
	if err := os.WriteFile(prefixFile, []byte("# comment\naabb\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := NewRandomPrefixReloader(RandomPrefixSource{PrefixFile: prefixFile})
	if err != nil {
		t.Fatalf("NewRandomPrefixReloader: %v", err)
	}
	if got := len(r.Current().Prefixes); got != 1 {
		t.Fatalf("expected 1 prefix, got %d", got)
	}
	// Invalid update must keep previous set.
	if err := os.WriteFile(prefixFile, []byte("invalid-hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r.Reload(noopPrefixLogger{}) {
		t.Fatal("expected invalid reload to be rejected")
	}
	if got := len(r.Current().Prefixes); got != 1 {
		t.Fatalf("expected previous set to be kept, got %d", got)
	}
	// Valid update swaps cleanly.
	if err := os.WriteFile(prefixFile, []byte("aabb\nccdd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !r.Reload(noopPrefixLogger{}) {
		t.Fatal("expected valid reload to apply")
	}
	if got := len(r.Current().Prefixes); got != 2 {
		t.Fatalf("expected 2 prefixes after reload, got %d", got)
	}
}

func TestReplayCache(t *testing.T) {
	c := NewReplayCache()
	var r [32]byte
	r[0] = 0x42
	if c.Seen(r[:]) {
		t.Fatal("first seen should return false")
	}
	if !c.Seen(r[:]) {
		t.Fatal("second seen should return true")
	}
	r[0] = 0x43
	if c.Seen(r[:]) {
		t.Fatal("distinct random should return false")
	}
}

func TestUTLSStdTLSConfigPreservesSecurityFields(t *testing.T) {
	hash := sha256.Sum256([]byte("test-key"))
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// 1. certificate_public_key_sha256 must keep VerifyPeerCertificate on QUIC.
	cfg, err := NewUTLSClient(context.Background(), nil, "example.com", option.OutboundTLSOptions{
		Enabled:                     true,
		ServerName:                  "example.com",
		CertificatePublicKeySHA256:  [][]byte{hash[:]},
		DisableSNI:                  true,
		CipherSuites:                []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
		UTLS:                        &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
	})
	if err != nil {
		t.Fatalf("NewUTLSClient (pin): %v", err)
	}
	uCfg := cfg.(*UTLSClientConfig)
	uCfg.config.Time = func() time.Time { return now }
	uCfg.config.EncryptedClientHelloConfigList = []byte{1, 2, 3}
	stdCfg := uCfg.stdTLSConfig()
	if !stdCfg.InsecureSkipVerify {
		t.Fatal("expected InsecureSkipVerify=true for pubkey pinning")
	}
	if stdCfg.VerifyPeerCertificate == nil {
		t.Fatal("VerifyPeerCertificate must not be dropped by stdTLSConfig")
	}
	if stdCfg.VerifyConnection != nil {
		t.Fatal("disable_sni CA VerifyConnection must not break pubkey-pinned self-signed certs")
	}
	if stdCfg.Time == nil || !stdCfg.Time().Equal(now) {
		t.Fatal("Time func must be copied by stdTLSConfig")
	}
	if len(stdCfg.CipherSuites) != 1 {
		t.Fatalf("CipherSuites len = %d, want 1", len(stdCfg.CipherSuites))
	}
	if !bytes.Equal(stdCfg.EncryptedClientHelloConfigList, []byte{1, 2, 3}) {
		t.Fatal("EncryptedClientHelloConfigList must be copied by stdTLSConfig")
	}

	// 2. disable_sni without pinning must install VerifyConnection.
	cfg2, err := NewUTLSClient(context.Background(), nil, "example.com", option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: "example.com",
		DisableSNI: true,
		UTLS:       &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
	})
	if err != nil {
		t.Fatalf("NewUTLSClient (disable_sni): %v", err)
	}
	stdCfg2 := cfg2.(*UTLSClientConfig).stdTLSConfig()
	if stdCfg2.ServerName != "" {
		t.Fatalf("expected empty SNI ServerName, got %q", stdCfg2.ServerName)
	}
	if stdCfg2.VerifyConnection == nil {
		t.Fatal("expected VerifyConnection to be set when disable_sni=true")
	}
	if err := stdCfg2.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Fatal("expected error for empty PeerCertificates")
	}

	// 3. Invalid client_random_prefix_len must be rejected.
	for _, badLen := range []int{-1, 33} {
		if _, err := NewUTLSClient(context.Background(), nil, "example.com", option.OutboundTLSOptions{
			Enabled:               true,
			ServerName:            "example.com",
			ClientRandomPrefixLen: badLen,
			UTLS:                  &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
		}); err == nil {
			t.Fatalf("expected error for client_random_prefix_len=%d", badLen)
		}
	}
}

func TestSTDClientDisableSNIWithCertDomain(t *testing.T) {
	cfg, err := NewSTDClient(context.Background(), nil, "sni.example.com", option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: "sni.example.com",
		CertDomain: "cert.example.com",
		DisableSNI: true,
	})
	if err != nil {
		t.Fatalf("NewSTDClient: %v", err)
	}
	stdCfg := cfg.(*STDClientConfig)
	if stdCfg.certDomain != "cert.example.com" {
		t.Fatalf("certDomain = %q, want cert.example.com", stdCfg.certDomain)
	}
	if stdCfg.config.ServerName != "" {
		t.Fatalf("expected empty SNI ServerName, got %q", stdCfg.config.ServerName)
	}
	if stdCfg.config.VerifyConnection == nil {
		t.Fatal("expected VerifyConnection to be set")
	}
}
