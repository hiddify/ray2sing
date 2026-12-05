package ray2sing

import (
	"testing"

	T "github.com/sagernet/sing-box/option"
)

func shadowquicOptions(t *testing.T, link string) (*T.Outbound, *T.ShadowQUICOutboundOptions) {
	t.Helper()
	out, err := ShadowQUICSingbox(link)
	if err != nil {
		t.Fatal(err)
	}
	if out.Type != "shadowquic" {
		t.Fatalf("type %q", out.Type)
	}
	return out, out.Options.(*T.ShadowQUICOutboundOptions)
}

// An sq:// link as Exclave and the reference clients write it: UDP over streams by default,
// zero_rtt by its presence.
func TestShadowQUICLink(t *testing.T) {
	out, options := shadowquicOptions(t, "sq://user:p%40ss@203.0.113.10:8443?sni=www.example.com&zero_rtt=true&alpn=h3,h2#my%20server")
	if out.Tag != "my server" || options.Server != "203.0.113.10" || options.ServerPort != 8443 {
		t.Fatalf("server: %q %+v", out.Tag, options.ServerOptions)
	}
	if options.Username != "user" || options.Password != "p@ss" || options.ServerName != "www.example.com" {
		t.Fatalf("account: %+v", options)
	}
	if !options.UDPOverStream || !options.ZeroRTTHandshake || len(options.ALPN) != 2 || options.ALPN[0] != "h3" {
		t.Fatalf("flags: %+v", options)
	}
	_, options = shadowquicOptions(t, "shadowquic://user:pass@sq.example.com?sni=www.example.com&udp_mode=datagram&cc=BBR")
	if options.ServerPort != 443 || options.UDPOverStream || options.ZeroRTTHandshake || options.CongestionControl != "bbr" {
		t.Fatalf("defaults: %+v", options)
	}
	if _, err := ShadowQUICSingbox("sq://user@sq.example.com:443?sni=www.example.com"); err == nil {
		t.Fatal("a link without a password parsed")
	}
}

// Both schemes reach the parser from a subscription.
func TestShadowQUICScheme(t *testing.T) {
	for _, scheme := range []string{"sq://", "shadowquic://"} {
		if configTypes[scheme] == nil {
			t.Fatalf("no parser for %s", scheme)
		}
	}
}
