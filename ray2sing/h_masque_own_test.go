package ray2sing

import (
	"testing"

	T "github.com/sagernet/sing-box/option"
)

// A masque:// link to a server that is not Cloudflare's went to Cloudflare's address over HTTP/2, and the scanner looked
// for Cloudflare's addresses.
func TestMasqueOwnServer(t *testing.T) {
	for link, want := range map[string]struct {
		h2v4, h2v6 string
		ipv6       bool
	}{
		"masque://AAAA@192.0.2.1:8443?transport=h2&sni=example.com":                                    {h2v4: "192.0.2.1:8443"},
		"masque://AAAA@[2001:db8::1]:443?transport=h2&sni=example.com":                                 {h2v6: "[2001:db8::1]:443", ipv6: true},
		"masque://id?key=AAAA&endpoint=192.0.2.1:443&cfdef=192.0.2.2:443&transport=h2&sni=example.com": {h2v4: "192.0.2.2:443"},
	} {
		out, _, err := MasqueLinkSingbox(link)
		if err != nil {
			t.Fatal(link, err)
		}
		options := out.Options.(*T.MASQUEOutboundOptions)
		if options.Device.EndpointH2V4 != want.h2v4 || options.Device.EndpointH2V6 != want.h2v6 || options.UseIPv6 != want.ipv6 || options.Scanner != nil {
			t.Errorf("%s: %+v, IPv6 %v, scanner %v", link, options.Device, options.UseIPv6, options.Scanner)
		}
	}
	// Cloudflare's own keeps the scanner
	_, warp, err := MasqueLinkSingbox("masque://AAAA@162.159.198.2:443?transport=h2")
	if err != nil {
		t.Fatal(err)
	}
	if scanner := warp.Options.(*T.WARPEndpointOptions).Scanner; scanner == nil || !scanner.Enabled {
		t.Error("the scanner is off for WARP")
	}
}
