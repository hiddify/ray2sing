package ray2sing

import (
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing/common/json/badoption"
)

// Hysteria v1 has no congestion control without a bandwidth and sing-box refuses an outbound without
// one, so a link that gives none gets these (Mbps): low enough for a mobile line, where a server that
// sends more than the line takes only loses packets.
const (
	hysteriaDefaultUpMbps   = 10
	hysteriaDefaultDownMbps = 50
)

// linkMbps reads a link's bandwidth in Mbps; def when it is missing, zero or not a number.
func linkMbps(value string, def int) int {
	if mbps, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && mbps > 0 {
		return mbps
	}
	return def
}

// parsePortRanges turns a port list ("443,20000-30000") into sing-box server_ports ("443:443",
// "20000:30000"); nil when it is not one.
func parsePortRanges(ports string) []string {
	ports = strings.ReplaceAll(ports, " ", "")
	if !portListRegex.MatchString(ports) {
		return nil
	}
	var ranges []string
	for _, part := range strings.Split(ports, ",") {
		low, high, isRange := strings.Cut(part, "-")
		if !isRange {
			high = low
		}
		ranges = append(ranges, low+":"+high)
	}
	return ranges
}

// hysteriaServerPorts returns the ports a link hops between: those of its authority, else mport= (or
// ports=).
func hysteriaServerPorts(u *UrlSchema) []string {
	if len(u.PortRanges) > 0 {
		return u.PortRanges
	}
	return parsePortRanges(getOneOfN(u.Params, "", "mport", "ports"))
}

// parseHopInterval reads the seconds between two port hops, "30", "30s" or a range "5-10". One that
// QUIC port hopping does not take (under 5 seconds) is left out, for the default of 30.
func parseHopInterval(value string) (interval badoption.Duration, intervalMax badoption.Duration) {
	low, high, isRange := strings.Cut(strings.ReplaceAll(value, " ", ""), "-")
	if !isRange {
		high = low
	}
	from, err := strconv.Atoi(strings.TrimSuffix(low, "s"))
	if err != nil {
		return 0, 0
	}
	to, err := strconv.Atoi(strings.TrimSuffix(high, "s"))
	if err != nil || from < 5 || to < from {
		return 0, 0
	}
	interval = badoption.Duration(time.Duration(from) * time.Second)
	if to > from {
		intervalMax = badoption.Duration(time.Duration(to) * time.Second)
	}
	return interval, intervalMax
}

// setPortOfRanges gives a link of a proxy that has only ports to hop between the first of them.
func (l *shareLink) setPortOfRanges(ranges []string) {
	if l.port == 0 && len(ranges) > 0 {
		low, _, _ := strings.Cut(ranges[0], ":")
		l.port = toUInt16(low, 0)
	}
}
