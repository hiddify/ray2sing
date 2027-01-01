package ray2sing

import (
	"strconv"
	"strings"
	"time"

	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// toDurationN reads "60s", "1m" or a number of seconds; nil when empty or invalid.
func toDurationN(s string) *badoption.Duration {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		seconds := toInt(s)
		if seconds <= 0 {
			return nil
		}
		d = time.Duration(seconds) * time.Second
	}
	bd := badoption.Duration(d)
	return &bd
}

func DnsttSingbox(vlessURL string) (*T.Outbound, error) {
	u, err := ParseUrl(vlessURL, 443)
	if err != nil {
		return nil, err
	}
	decoded := u.Params
	// uot := T.UDPOverTCPOptions{
	// 	Enabled: getOneOfN(decoded, "", "uot") != "false" && getOneOfN(decoded, "", "uot") != "0",
	// }
	d := &T.DnsttOptions{
		DialerOptions: getDialerOptions(decoded),
		PublicKey:     getOneOfN(decoded, "", "pubkey", "publickey", "serverpublickey"),
		Domain:        getOneOfN(decoded, "", "domain", "serveraddress", "address"),
		Resolvers:     strings.Split(getOneOfN(decoded, "", "resolver"), ","),
		// TunnelPerResolver: toInt(getOneOfN(decoded, "1", "tunnelperresolver")),

		PreTestDomain:     getOneOfN(decoded, "", "pretest-domain"),
		PreTestRecordType: getOneOfN(decoded, "", "pretest-record-type"),
		RecordType:        getOneOfN(decoded, "", "record-type"),
		UTLSClientHelloID: getOneOfN(decoded, "", "utls"),

		DnsttCompat:    toBool(getOneOfN(decoded, "false", "dnstt-compat"), false),
		ClientIDSize:   toIntN(getOneOfN(decoded, "", "clientid-size")),
		MaxQnameLen:    toIntN(getOneOfN(decoded, "", "max-qname-len")),
		MaxNumLabels:   toIntN(getOneOfN(decoded, "", "max-num-labels")),
		RPS:            toFloatN(getOneOfN(decoded, "", "rps")),
		SingleResolver: toBool(getOneOfN(decoded, "false", "single-resolver"), false),

		MTU: toIntN(getOneOfN(decoded, "0", "mtu")),

		MaxStreams: toIntN(getOneOfN(decoded, "", "max-streams")),

		IdleTimeout: toDurationN(getOneOfN(decoded, "", "idle-timeout")),
		KeepAlive:   toDurationN(getOneOfN(decoded, "", "keepalive")),
		// OpenStreamTimeout    *badoption.Duration `json:"open-stream-timeout,omitempty"`

		// ReconnectMinDelay    *badoption.Duration `json:"reconnect-min,omitempty"`
		// ReconnectMaxDelay    *badoption.Duration `json:"reconnect-max,omitempty"`
		// SessionCheckInterval *badoption.Duration `json:"session-check-interval,omitempty"`
		// HandshakeTimeout     *badoption.Duration `json:"handshake-timeout,omitempty"`
		// UdpTimeout      *badoption.Duration `json:"udp-timeout,omitempty"`
		UdpAcceptErrors: toBool(getOneOfN(decoded, "false", "udp-accept-errors"), false),
		UdpSharedSocket: toBool(getOneOfN(decoded, "true", "udp-shared-socket"), true),
		UdpWorkers:      toIntN(getOneOfN(decoded, "", "udp-workers")),
		SmartPool:       withDiscovery(smartPoolOption(getOneOfN(decoded, "", "smart-pool", "smart_pool")), decoded, true),

		// UDPOverTCP: &uot,
	}

	if d.ClientIDSize == nil && d.RecordType == "" && getOneOfN(decoded, "", "dnstt-compat") == "" {
		d.DnsttCompat = true
	}
	return &T.Outbound{
		Tag:     u.Name + "§hide§",
		Type:    "dnstt",
		Options: d,
	}, nil
}

// writeDnsttLink is the other half of DnsttSingbox.
func writeDnsttLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.DnsttOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := &shareLink{scheme: "dnstt", name: out.Tag, host: options.Domain}
	number := func(key string, value *int) {
		if value != nil {
			link.set(key, strconv.Itoa(*value))
		}
	}
	duration := func(key string, value *badoption.Duration) {
		if value != nil {
			link.set(key, value.Build().String())
		}
	}
	link.set("pubkey", options.PublicKey)
	link.set("domain", options.Domain)
	link.setList("resolver", options.Resolvers)
	link.set("pretest-domain", options.PreTestDomain)
	link.set("pretest-record-type", options.PreTestRecordType)
	link.set("record-type", options.RecordType)
	link.set("utls", options.UTLSClientHelloID)
	link.set("dnstt-compat", boolParam(options.DnsttCompat))
	number("clientid-size", options.ClientIDSize)
	number("max-qname-len", options.MaxQnameLen)
	number("max-num-labels", options.MaxNumLabels)
	if options.RPS != nil {
		link.set("rps", strconv.FormatFloat(*options.RPS, 'f', -1, 64))
	}
	link.setBool("single-resolver", options.SingleResolver)
	number("mtu", options.MTU)
	number("max-streams", options.MaxStreams)
	duration("idle-timeout", options.IdleTimeout)
	duration("keepalive", options.KeepAlive)
	link.setBool("udp-accept-errors", options.UdpAcceptErrors)
	link.set("udp-shared-socket", boolParam(options.UdpSharedSocket))
	number("udp-workers", options.UdpWorkers)
	link.setSmartPool(options.SmartPool)
	link.setDialer(options.DialerOptions)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
