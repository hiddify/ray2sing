package ray2sing

import (
	"context"
	"slices"
	"testing"

	T "github.com/sagernet/sing-box/option"
)

// warpPorts are the scanner's ports and the server port of the WARP endpoint in front of the
// network that link gives.
func warpPorts(t *testing.T, link string) ([]uint16, uint16) {
	t.Helper()
	options, err := Ray2SingboxOptions(context.Background(), link, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range options.Endpoints {
		if warp, ok := endpoint.Options.(*T.WARPEndpointOptions); ok && warp.Detour.Tag == "" {
			return warp.Scanner.Ports, warp.ServerPort
		}
	}
	t.Fatal("no WARP endpoint")
	return nil, 0
}

// hiddify-core#272: the port of a masque:// link was lost once the scanner was on.
func TestMasqueLinkPort(t *testing.T) {
	const key = "key=MHcCAQEEIA&peer=MFkw"
	for link, want := range map[string][]uint16{
		"masque://device?endpoint=162.159.198.2:8443#a":                                  {8443},
		"masque://device?" + key + "&endpoint=162.159.198.2:8095#a":                      {8095},
		"masque://device?endpoint=162.159.198.2:443#a":                                   nil,
		"masque://device?endpoint=162.159.198.2:443&endpoint6=[2606:4700:103::2]:8443#a": {443, 8443},
		"masque://device#a": nil,
	} {
		if ports, _ := warpPorts(t, link); !slices.Equal(ports, want) {
			t.Errorf("%s: scans %v, want %v", link, ports, want)
		}
	}
}

// Psiphon's servers carry UDP only to 443 and 8443 of the MASQUE ports, so the tunnel whose
// handshake goes through one scans those; a port of the link's own is kept.
func TestHandshakeViaPsiphonPorts(t *testing.T) {
	for link, want := range map[string]struct {
		ports  []uint16
		server uint16
	}{
		"aether://?protocol=masque&handshake_via=DE#a":                       {ports: []uint16{443, 8443}},
		"aether://?protocol=wg-over-masque&handshake_via=DE#a":               {ports: []uint16{443, 8443}},
		"masque://device?handshake_via=DE#a":                                 {ports: []uint16{443, 8443}},
		"warp://id@auto?mode=masque&scan_ports=4443&handshake_via=DE#a":      {ports: []uint16{4443}},
		"aether://162.159.198.1:8443?protocol=masque&handshake_via=DE#a":     {server: 8443},
		"aether://?protocol=masque&handshake_via=socks5://198.51.100.1:80#a": {},
		"warp://id@auto?mode=auto&vhttp=h3&handshake_via=DE#a":               {},
		"aether://?protocol=masque#a":                                        {},
	} {
		if ports, server := warpPorts(t, link); !slices.Equal(ports, want.ports) || server != want.server {
			t.Errorf("%s: scans %v, server port %d, want %+v", link, ports, server, want)
		}
	}
}
