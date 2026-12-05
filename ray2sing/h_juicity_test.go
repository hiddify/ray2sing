package ray2sing

import (
	"context"
	"strings"
	"testing"

	T "github.com/sagernet/sing-box/option"
)

func juicityOptions(t *testing.T, link string) (*T.Outbound, *T.JuicityOutboundOptions) {
	t.Helper()
	out, err := JuicitySingbox(link)
	if err != nil {
		t.Fatal(err)
	}
	if out.Type != "juicity" {
		t.Fatalf("type %q", out.Type)
	}
	return out, out.Options.(*T.JuicityOutboundOptions)
}

// The link `juicity-server generate-sharelink` writes for a self-signed certificate: the pinned
// hash checks the server, so allow_insecure does not make the outbound insecure.
func TestJuicityPinnedLink(t *testing.T) {
	out, options := juicityOptions(t, "juicity://2bd2d1f1-5fd5-4dfa-9b0a-5a1b3f6f4f5e:p%40ss@203.0.113.10:23182?allow_insecure=1&congestion_control=BBR&pinned_certchain_sha256=aQc4fdF4Nh0DvC7jIkd3kwZzMk0hQfCHh2OZwBDQ4rc%3D&sni=example.com#my%20server")
	if out.Tag != "my server" || options.Server != "203.0.113.10" || options.ServerPort != 23182 {
		t.Fatalf("server: %q %+v", out.Tag, options.ServerOptions)
	}
	if options.UUID != "2bd2d1f1-5fd5-4dfa-9b0a-5a1b3f6f4f5e" || options.Password != "p@ss" || options.CongestionControl != "bbr" {
		t.Fatalf("account: %+v", options)
	}
	if options.PinnedCertchainSHA256 != "aQc4fdF4Nh0DvC7jIkd3kwZzMk0hQfCHh2OZwBDQ4rc=" {
		t.Fatalf("pin %q", options.PinnedCertchainSHA256)
	}
	if tls := options.TLS; tls == nil || !tls.Enabled || tls.Insecure || tls.ServerName != "example.com" {
		t.Fatalf("tls: %+v", options.TLS)
	}
	if options.Underlay {
		t.Fatal("underlay without underlay=1")
	}
}

// allow_insecure with no hash is insecure; underlay=1 and ech are read; the default port is 443.
func TestJuicityInsecureUnderlayLink(t *testing.T) {
	_, options := juicityOptions(t, "juicity://uuid:pass@example.com?allow_insecure=1&underlay=1&ech=1&alpn=h3")
	if options.ServerPort != 443 || !options.TLS.Insecure || !options.Underlay {
		t.Fatalf("options: %+v %+v", options, options.TLS)
	}
	if options.TLS.ECH == nil || !options.TLS.ECH.Enabled || len(options.TLS.ALPN) != 1 {
		t.Fatalf("tls: %+v", options.TLS)
	}
	if _, options = juicityOptions(t, "juicity://uuid:pass@example.com:443?ech=0"); options.TLS.ECH != nil {
		t.Fatalf("ech=0: %+v", options.TLS.ECH)
	}
}

// A juicity:// line in a subscription becomes the outbound.
func TestJuicityInSubscription(t *testing.T) {
	options, err := Ray2SingboxOptions(context.Background(), "juicity://uuid:pass@example.com:443?sni=example.com#j1", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, outbound := range options.Outbounds {
		if outbound.Type == "juicity" && strings.HasPrefix(outbound.Tag, "j1") {
			return
		}
	}
	t.Fatalf("outbounds: %+v", options.Outbounds)
}
