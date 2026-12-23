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
