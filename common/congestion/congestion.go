package congestion

import (
	"fmt"
	"strings"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	cubic "github.com/sagernet/sing-quic/congestion_meta1"
	bbr "github.com/sagernet/sing-quic/congestion_meta2"
)

// NewCongestionControl takes an initial window in packets, not a fixed cap.
// Each connection supplies its own initial datagram size.
func NewCongestionControl(name string, cwnd int, timeFunc func() time.Time) (func(*quic.Conn) congestion.CongestionControl, error) {
	build, err := senderFactory(name, cwnd, timeFunc)
	if err != nil {
		return nil, err
	}
	return func(conn *quic.Conn) congestion.CongestionControl {
		return build(conn.InitialPacketSize())
	}, nil
}

func senderFactory(name string, cwnd int, timeFunc func() time.Time) (func(congestion.ByteCount) congestion.CongestionControl, error) {
	algorithm := strings.ToLower(name)
	minPackets, maxPackets := 4, int(congestion.MaxCongestionWindowPackets)
	if algorithm == "cubic" || algorithm == "reno" {
		minPackets, maxPackets = 2, cubic.MaxCongestionWindowPackets
	}
	if cwnd != 0 && (cwnd < minPackets || cwnd > maxPackets) {
		return nil, fmt.Errorf("cwnd must be 0 or between %d and %d packets", minPackets, maxPackets)
	}
	var profile bbr.Profile
	switch algorithm {
	case "", "bbr", "bbr2", "bbr3", "bbr_standard":
		profile = bbr.ProfileStandard
	case "bbr_aggressive":
		profile = bbr.ProfileAggressive
	case "bbr_conservative":
		profile = bbr.ProfileConservative
	case "cubic", "reno":
		if timeFunc == nil {
			timeFunc = time.Now
		}
		clock := cubic.DefaultClock{TimeFunc: timeFunc}
		return func(size congestion.ByteCount) congestion.CongestionControl {
			return cubic.NewCubicSenderWithInitialWindow(clock, size, algorithm == "reno", cwnd)
		}, nil
	default:
		return nil, fmt.Errorf("unknown congestion control: %s", name)
	}
	return func(size congestion.ByteCount) congestion.CongestionControl {
		return bbr.NewBbrSenderWithInitialWindow(size, profile, cwnd)
	}, nil
}
