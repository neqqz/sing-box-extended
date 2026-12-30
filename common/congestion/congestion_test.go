package congestion

import (
	"testing"

	"github.com/sagernet/quic-go/congestion"
)

func TestNewCongestionControl(t *testing.T) {
	cases := []struct {
		name    string
		wantErr bool
	}{
		{"", false},
		{"bbr", false},
		{"bbr2", false},
		{"bbr3", false},
		{"bbr_standard", false},
		{"bbr_aggressive", false},
		{"bbr_conservative", false},
		{"cubic", false},
		{"reno", false},
		{"BBR", false},
		{"BBR3", false},
		{"unknown_algo", true},
	}

	for _, tc := range cases {
		_, err := NewCongestionControl(tc.name, 32, nil)
		if tc.wantErr && err == nil {
			t.Errorf("expected error for %q, got nil", tc.name)
		} else if !tc.wantErr && err != nil {
			t.Errorf("unexpected error for %q: %v", tc.name, err)
		}
	}
}

func TestInitialWindow(t *testing.T) {
	for _, name := range []string{"", "bbr", "BBR2", "bbr3", "bbr_standard", "bbr_aggressive", "bbr_conservative", "cubic", "reno"} {
		for _, packets := range []int{-1, 0, 1, 2, 3, 4, 16, 64, 128, 20000, 20001} {
			build, err := senderFactory(name, packets, nil)
			minWindow := 4
			if name == "cubic" || name == "reno" {
				minWindow = 2
			}
			invalid := packets != 0 && (packets < minWindow || packets > 20000)
			if (err != nil) != invalid {
				t.Fatalf("%q cwnd=%d: %v", name, packets, err)
			}
			if invalid {
				continue
			}
			want := packets
			if want == 0 {
				want = 32
			}
			for _, size := range []congestion.ByteCount{1200, 1350} {
				if got := build(size).GetCongestionWindow(); got != congestion.ByteCount(want)*size {
					t.Fatalf("%q cwnd=%d size=%d: got %d bytes", name, packets, size, got)
				}
			}
		}
	}
}
