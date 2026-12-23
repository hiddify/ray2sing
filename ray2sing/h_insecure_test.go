package ray2sing

import (
	"testing"

	T "github.com/sagernet/sing-box/option"
)

// Links name "do not check the certificate" both insecure and allowInsecure, with 1 or true; the QUIC
// protocols read only some of them, so a server with a self-signed certificate was refused.
func TestQUICLinksInsecure(t *testing.T) {
	for _, scheme := range []string{"hysteria2", "hy2", "hysteria", "tuic"} {
		for query, want := range map[string]bool{
			"insecure=1":                       true,
			"insecure=true":                    true,
			"allowInsecure=1":                  true,
			"allowInsecure=true":               true,
			"allow_insecure=1":                 true,
			"insecure=0&allowInsecure=0":       false,
			"insecure=false":                   false,
			"allowInsecure=false":              false,
			"alpn=h3":                          false,
			"insecure=&allowInsecure=&alpn=h3": false,
		} {
			link := scheme + "://user:pass@192.0.2.1:443?sni=example.com&" + query
			var out *T.Outbound
			var err error
			switch scheme {
			case "hysteria":
				out, err = HysteriaSingbox(link)
			case "tuic":
				out, err = TuicSingbox(link)
			default:
				out, err = Hysteria2Singbox(link)
			}
			if err != nil {
				t.Fatalf("%s: %v", link, err)
			}
			tls := out.Options.(T.OutboundTLSOptionsWrapper).TakeOutboundTLSOptions()
			if tls.Insecure != want {
				t.Errorf("%s: insecure %v, want %v", link, tls.Insecure, want)
			}
		}
	}
}

// Hysteria2 and TUIC links kept only that ECH is on, not its config, and took an empty or false ech= as on.
func TestQUICLinksECH(t *testing.T) {
	for _, scheme := range []string{"hysteria2", "tuic"} {
		for ech, want := range map[string]string{"": "off", "0": "off", "false": "off", "1": "on", "AEX%2BDQBBzQAgACA": "config"} {
			out, err := processSingleConfig(scheme+"://user:pass@192.0.2.1:443?sni=example.com&ech="+ech, false)
			if err != nil {
				t.Fatal(err)
			}
			options := out.outbound.Options.(T.OutboundTLSOptionsWrapper).TakeOutboundTLSOptions().ECH
			got := "off"
			if options != nil && len(options.Config) > 0 {
				got = "config"
			} else if options != nil && options.Enabled {
				got = "on"
			}
			if got != want {
				t.Errorf("%s ech=%q: %s, want %s", scheme, ech, got, want)
			}
		}
	}
}
