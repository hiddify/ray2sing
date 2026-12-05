package ray2sing

import (
	"testing"

	T "github.com/sagernet/sing-box/option"
)

func snellOptions(t *testing.T, link string) *T.SnellOutboundOptions {
	t.Helper()
	out, err := SnellSingbox(link)
	if err != nil {
		t.Fatal(err)
	}
	if out.Type != "snell" {
		t.Fatalf("type %q", out.Type)
	}
	return out.Options.(*T.SnellOutboundOptions)
}

// snell-server v5 is the current release and its links say version=5: sing-box's outbound has no
// version 5, and a v5 server speaks v4, so the link becomes a v4 outbound with its obfs.
func TestSnellV5LinkIsV4(t *testing.T) {
	options := snellOptions(t, "snell://psk1@203.0.113.10:8443?version=5&obfs=tls&obfs-host=example.com#s5")
	if options.Version != 4 || options.PSK != "psk1" || options.ServerPort != 8443 {
		t.Fatalf("options: %+v", options)
	}
	if options.ObfsOptions.ObfsMode != "tls" || options.ObfsOptions.ObfsHost != "example.com" {
		t.Fatalf("obfs: %+v", options.ObfsOptions)
	}
	if _, err := options.MarshalJSON(); err != nil {
		t.Fatal(err)
	}
}

// No version is v4; version 6 keeps its mode.
func TestSnellV4AndV6Links(t *testing.T) {
	if options := snellOptions(t, "snell://psk1@example.com:443?obfs=http"); options.Version != 4 || options.ObfsOptions.ObfsMode != "http" {
		t.Fatalf("v4: %+v", options)
	}
	if options := snellOptions(t, "snell://psk1@example.com:443?version=6&mode=quic"); options.Version != 6 || options.V6Options.Mode != "quic" {
		t.Fatalf("v6: %+v", options)
	}
}
