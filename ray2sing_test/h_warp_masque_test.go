package ray2sing_test

import (
	"testing"

	"github.com/hiddify/ray2sing/ray2sing"
	T "github.com/sagernet/sing-box/option"
)

func TestWarpMASQUEAndScannerParams(t *testing.T) {
	endpoint, err := ray2sing.WarpSingbox("warp://id@auto?mode=masque&masque_sni=a.example.com,b.example.com&masque_sni_labels=x,y" +
		"&opener=quic-v2&opener_wait=1s&refused_retries=0&data_check=1&scan_mode=stealth&port_order=alternate-first" +
		"&probe_interval=200ms&probe_jitter=50ms&scan_enough=2&scan_exclude=162.159.198.1,162.159.198.2:443,bad#w")
	if err != nil {
		t.Fatal(err)
	}
	options := endpoint.Options.(*T.WARPEndpointOptions)
	masque, scanner := options.MASQUE, options.Scanner
	if masque.ServerName != "a.example.com" || len(masque.ServerNames) != 1 || len(masque.ServerNameLabels) != 2 ||
		masque.Opener != "quic-v2" || masque.OpenerWait == 0 || masque.RefusedRetries != -1 || masque.DataCheck == nil {
		t.Fatalf("masque %+v", masque)
	}
	if scanner.Mode != T.WARPScanModeStealth || scanner.PortOrder != T.WARPScanPortOrderAlternateFirst || scanner.ProbeInterval == 0 ||
		scanner.ProbeJitter == 0 || scanner.Enough != 2 || len(scanner.ExcludeAddresses) != 2 {
		t.Fatalf("scanner %+v", scanner)
	}
}

// A psiphon:// link's region is a country code in upper case or none (auto), which the outbound
// would fail otherwise, and its mode is Aether's --psiphon-mode.
func TestPsiphonRegionAndMode(t *testing.T) {
	for link, want := range map[string][2]string{
		"psiphon://?region=de&mode=CDN#a":                   {"DE", "cdn"},
		"psiphon://?region=auto&mode=other#b":               {"", ""},
		"psiphon://?egress_region=US&psiphon_mode=direct#c": {"US", "direct"},
	} {
		outbound, err := ray2sing.PsiphonSingbox(link)
		if err != nil {
			t.Fatal(err)
		}
		options := outbound.Options.(*T.PsiphonOutboundOptions)
		if options.EgressRegion != want[0] || options.ProtocolMode != want[1] {
			t.Fatalf("%s: %q %q", link, options.EgressRegion, options.ProtocolMode)
		}
	}
}
