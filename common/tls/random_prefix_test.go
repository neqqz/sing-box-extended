package tls

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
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
