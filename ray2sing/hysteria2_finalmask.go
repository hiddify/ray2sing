package ray2sing

import (
	"math"
	"strconv"
	"strings"

	T "github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
	"time"
)

// xrayQuicParams is the part of Xray's finalmask quicParams that the sing-box hysteria2
// outbound has an option for.
type xrayQuicParams struct {
	Congestion              string           `json:"congestion"`
	BbrProfile              string           `json:"bbrProfile"`
	BrutalUp                sjson.RawMessage `json:"brutalUp"`
	BrutalDown              sjson.RawMessage `json:"brutalDown"`
	MaxIdleTimeout          int64            `json:"maxIdleTimeout"`
	KeepAlivePeriod         int64            `json:"keepAlivePeriod"`
	DisablePathMTUDiscovery bool             `json:"disablePathMTUDiscovery"`
	DisableChromeParrot     bool             `json:"disableChromeParrot"`
	// UDPHop is port hopping as Xray wrote it before it became the udphop mask
	UDPHop *struct {
		Ports    any `json:"ports"`
		Interval any `json:"interval"`
	} `json:"udpHop"`
}

type linkHysteriaFinalMask struct {
	UDP        []T.FinalMaskItem `json:"udp"`
	QuicParams *xrayQuicParams   `json:"quicParams"`
}

// applyHysteria2FinalMask reads the Xray finalmask (fm=) of a hysteria2 link.
//
// Xray's hysteria has no obfs of its own: salamander is a udp finalmask, and Xray links carry it
// both in fm and in the standard obfs= parameter. The fm mask is applied on the dialer socket
// (see applyFinalMask), so the outbound's own obfs is dropped, or salamander would run twice.
//
// quicParams is not a mask: its congestion and QUIC settings become hysteria2 options, as does
// its udpHop, the older form of the udphop mask.
func applyHysteria2FinalMask(link string, opts *T.Hysteria2OutboundOptions) {
	content, err := finalMaskParam(link)
	if err != nil || strings.TrimSpace(content) == "" {
		return // applyFinalMask reports a bad fm
	}
	var fm linkHysteriaFinalMask
	if err := sjson.Unmarshal([]byte(content), &fm); err != nil {
		return
	}
	if _, err := parseFinalMask(link); err != nil {
		fm.UDP = nil // applyFinalMask leaves the masks out, so they take the place of no option here
	}
	hopMask := false
	for _, mask := range fm.UDP {
		switch strings.ToLower(mask.Type) {
		case "salamander":
			opts.Obfs = nil
		case "udphop": // the mask hops, on the dialer socket
			hopMask = true
			opts.ServerPorts, opts.HopInterval, opts.HopIntervalMax = nil, 0, 0
		}
	}
	q := fm.QuicParams
	if q == nil {
		return
	}
	// one that can not be read is left out and told, the rest is used
	unread := func(field string, err error) {
		opts.FieldErrors = append(opts.FieldErrors, fieldError("fm quicParams."+field, err, link))
	}
	up, err := xrayBandwidthMbps(q.BrutalUp)
	if err != nil {
		unread("brutalUp", err)
	}
	down, err := xrayBandwidthMbps(q.BrutalDown)
	if err != nil {
		unread("brutalDown", err)
	}
	switch strings.ToLower(q.Congestion) {
	case "", "brutal", "force-brutal":
		// sing-box sends with Brutal at min(up, server rx) when up is set, BBR otherwise
		opts.UpMbps = up
	case "bbr", "reno":
		// BBR: no up, so sing-box does not pick Brutal (it has no Reno)
	default:
		unread("congestion", E.New("unknown congestion control"))
	}
	opts.DownMbps = down
	if q.UDPHop != nil && !hopMask {
		if ports := parsePortRanges(jsonText(q.UDPHop.Ports)); ports != nil {
			opts.ServerPorts = ports
			opts.HopInterval, opts.HopIntervalMax = parseHopInterval(jsonText(q.UDPHop.Interval))
		}
	}
	if profile := strings.ToLower(q.BbrProfile); profile != "" {
		opts.BBRProfile = profile
	}
	if q.MaxIdleTimeout > 0 {
		opts.IdleTimeout = badoption.Duration(time.Duration(q.MaxIdleTimeout) * time.Second)
	}
	if q.KeepAlivePeriod > 0 {
		opts.KeepAlivePeriod = badoption.Duration(time.Duration(q.KeepAlivePeriod) * time.Second)
	}
	opts.DisablePathMTUDiscovery = opts.DisablePathMTUDiscovery || q.DisablePathMTUDiscovery
	opts.DisableChromeParrot = opts.DisableChromeParrot || q.DisableChromeParrot
}

// jsonText is a JSON string or number as text.
func jsonText(value any) string {
	switch value := value.(type) {
	case string:
		return value
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64)
	}
	return ""
}

// xrayBandwidthMbps converts an Xray Bandwidth ("100 mbps", "1g", a number of bytes per second)
// to sing-box Mbps. Xray's units are bits in powers of 1024, divided by 8 to bytes per second.
func xrayBandwidthMbps(raw sjson.RawMessage) (int, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0, nil
	}
	if unquoted, err := strconv.Unquote(s); err == nil {
		s = unquoted
	}
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 0, nil
	}
	idx := len(s)
	for i, c := range s {
		if (c < '0' || c > '9') && c != '.' {
			idx = i
			break
		}
	}
	val, err := strconv.ParseFloat(s[:idx], 64)
	if err != nil {
		return 0, err
	}
	mul := 1.0
	switch strings.TrimSpace(s[idx:]) {
	case "", "b", "bps":
	case "k", "kb", "kbps":
		mul = 1 << 10
	case "m", "mb", "mbps":
		mul = 1 << 20
	case "g", "gb", "gbps":
		mul = 1 << 30
	case "t", "tb", "tbps":
		mul = 1 << 40
	default:
		return 0, E.New("unsupported unit: ", s[idx:])
	}
	bytesPerSecond := val * mul / 8
	if bytesPerSecond <= 0 {
		return 0, nil
	}
	// sing-box: 1 Mbps = 125000 bytes per second
	return max(1, int(math.Round(bytesPerSecond/125000))), nil
}

// hysteria2QuicParams is the other half of applyHysteria2FinalMask: the options that only Xray's quicParams have
// a place for in a link.
func hysteria2QuicParams(opts *T.Hysteria2OutboundOptions) map[string]any {
	params := map[string]any{}
	if opts.UpMbps > 0 {
		params["congestion"] = "brutal"
		params["brutalUp"] = xrayBandwidthText(opts.UpMbps)
	}
	if opts.DownMbps > 0 {
		params["brutalDown"] = xrayBandwidthText(opts.DownMbps)
	}
	if opts.BBRProfile != "" {
		params["bbrProfile"] = opts.BBRProfile
	}
	if seconds := int64(opts.IdleTimeout.Build() / time.Second); seconds > 0 {
		params["maxIdleTimeout"] = seconds
	}
	if seconds := int64(opts.KeepAlivePeriod.Build() / time.Second); seconds > 0 {
		params["keepAlivePeriod"] = seconds
	}
	if opts.DisablePathMTUDiscovery {
		params["disablePathMTUDiscovery"] = true
	}
	if opts.DisableChromeParrot {
		params["disableChromeParrot"] = true
	}
	return params
}

// xrayBandwidthText is the other half of xrayBandwidthMbps. Xray's "mbps" is of 1024*1024 bits, and sing-box's
// is not, so it is written in bits.
func xrayBandwidthText(mbps int) string {
	return strconv.Itoa(mbps*1000000) + " bps"
}
