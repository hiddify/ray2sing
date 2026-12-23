package ray2sing

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	T "github.com/sagernet/sing-box/option"
)

func hysteria2Options(t *testing.T, link string) *T.Hysteria2OutboundOptions {
	t.Helper()
	out, err := processSingleConfig(link, false)
	if err != nil {
		t.Fatalf("%s: %v", link, err)
	}
	return out.outbound.Options.(*T.Hysteria2OutboundOptions)
}

// The certificate pin of a Hysteria2 link was not read, so a pinned server was not checked by its pin.
func TestHysteria2PinnedCertificate(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	for _, query := range []string{
		"insecure=1&pinSHA256=" + pin,
		"pinSHA256=" + strings.TrimSuffix(strings.Repeat("AB:", 32), ":"),
		"pinSHA256=" + strings.TrimSuffix(strings.Repeat("ab-", 32), "-"),
		"allowInsecure=1&pcs=" + pin,
	} {
		pins := hysteria2Options(t, "hysteria2://pass@192.0.2.1:443?sni=example.com&"+query).TLS.CertificateSHA256
		if len(pins) != 1 || len(pins[0]) != 32 || pins[0][0] != 0xab {
			t.Errorf("%s: pins %v", query, pins)
		}
	}
}

// Port hopping comes in the port of the link, in mport=, or in the quicParams of fm=.
func TestHysteria2PortHopping(t *testing.T) {
	fm := func(content string) string { return "fm=" + url.QueryEscape(content) }
	const base = "hysteria2://pass@192.0.2.1:443"
	for link, want := range map[string]struct {
		ports         []string
		interval, max int
	}{
		base + "?sni=a.com":                          {},
		base + ",20000-30000?hop-interval=15":        {[]string{"443:443", "20000:30000"}, 15, 0},
		base + "?mport=20000-30000&hopInterval=5-10": {[]string{"20000:30000"}, 5, 10},
		base + "?mport=20000-30000&hopInterval=1":    {[]string{"20000:30000"}, 0, 0},
		base + "?mport=none":                         {},
		base + "?" + fm(`{"quicParams":{"udpHop":{"ports":"20000-30000,443","interval":"5-10"}}}`): {[]string{"20000:30000", "443:443"}, 5, 10},
		base + "?" + fm(`{"quicParams":{"udpHop":{"ports":4443,"interval":30}}}`):                  {[]string{"4443:4443"}, 30, 0},
		// the udphop mask hops by itself, so the outbound must not
		base + ",444-445?" + fm(`{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","remotePorts":"444-445"}}]}`): {},
	} {
		options := hysteria2Options(t, link)
		if !reflect.DeepEqual([]string(options.ServerPorts), want.ports) ||
			time.Duration(options.HopInterval) != time.Duration(want.interval)*time.Second ||
			time.Duration(options.HopIntervalMax) != time.Duration(want.max)*time.Second {
			t.Errorf("%s: %v %v %v", link, options.ServerPorts, options.HopInterval, options.HopIntervalMax)
		}
	}
}

// A Hysteria v1 link without its bandwidth was refused; sing-box needs one, so it gets a default.
func TestHysteriaBandwidth(t *testing.T) {
	for query, want := range map[string][2]int{
		"upmbps=100&downmbps=200": {100, 200},
		"upmbps=100":              {100, hysteriaDefaultDownMbps},
		"upmbps=0&downmbps=x":     {hysteriaDefaultUpMbps, hysteriaDefaultDownMbps},
		"":                        {hysteriaDefaultUpMbps, hysteriaDefaultDownMbps},
	} {
		out, err := HysteriaSingbox("hysteria://192.0.2.1:443?auth=x&peer=a.com&" + query)
		if err != nil {
			t.Fatalf("%q: %v", query, err)
		}
		options := out.Options.(*T.HysteriaOutboundOptions)
		if options.UpMbps != want[0] || options.DownMbps != want[1] {
			t.Errorf("%q: up %d, down %d", query, options.UpMbps, options.DownMbps)
		}
	}
}
