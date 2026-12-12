package ray2sing

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"testing"

	T "github.com/sagernet/sing-box/option"
)

// the ECHConfigList of tls-ech.dev, with a "+" to check the unescaped-link case
const hECHConfig = "AEn+DQBFKwAgACABWIHUGj4u+PIggYXcR5JF0gYk3dCRioBW8uJq9H4mKAAIAAEAAQABAANAEnB1YmxpYy50bHMtZWNoLmRldgAA"

// hECHPEM checks the config is the PEM the core reads (common/tls/ech.go) and holds hECHConfig.
func hECHPEM(t *testing.T, ech *T.OutboundECHOptions) {
	t.Helper()
	if ech == nil || !ech.Enabled || len(ech.Config) != 1 {
		t.Fatalf("ech: %+v", ech)
	}
	block, rest := pem.Decode([]byte(ech.Config[0]))
	want, _ := base64.StdEncoding.DecodeString(hECHConfig)
	if block == nil || block.Type != "ECH CONFIGS" || len(rest) != 0 || !bytes.Equal(block.Bytes, want) {
		t.Fatalf("not an ECH CONFIGS pem of the link's config: %q", ech.Config[0])
	}
}

// A warp:// link's ech, ech_config and echConfigList were ignored. The config is a PEM the core
// reads (raw base64 it refuses with "invalid ECH configs pem"), and ech=0 makes no MASQUE options.
func TestWarpECH(t *testing.T) {
	for _, key := range []string{"ech", "ech_config", "echConfigList"} {
		hECHPEM(t, warpOptions(t, "warp://p1@auto?"+key+"="+hEscape(hECHConfig)).MASQUE.TLS.ECH)
	}
	// a "+" read as a space from an unescaped link
	hECHPEM(t, warpOptions(t, "warp://p1@auto?ech_config="+hECHConfig).MASQUE.TLS.ECH)

	ech := warpOptions(t, "warp://p1@auto?ech=1&ech_query_server_name=cloudflare-ech.com").MASQUE.TLS.ECH
	if ech == nil || !ech.Enabled || len(ech.Config) != 0 || ech.QueryServerName != "cloudflare-ech.com" {
		t.Fatalf("ech=1: %+v", ech)
	}
	// WARP's own name has no ECH config to fetch
	if ech := warpOptions(t, "warp://p1@auto?ech=1").MASQUE.TLS.ECH; ech == nil || !ech.Enabled || len(ech.Config) != 0 || ech.QueryServerName != "cloudflare-ech.com" {
		t.Fatalf("ech=1 alone: %+v", ech)
	}
	if ech := warpOptions(t, "warp://p1@auto?ech_query_server_name=cloudflare-ech.com").MASQUE.TLS.ECH; ech == nil || !ech.Enabled || ech.QueryServerName != "cloudflare-ech.com" {
		t.Fatalf("query server name alone: %+v", ech)
	}
	if options := warpOptions(t, "warp://p1@auto?ech=0"); options.MASQUE != nil {
		t.Fatalf("ech=0 made MASQUE options: %+v", options.MASQUE)
	}
	if options := warpOptions(t, "warp://p1@auto?ech=false&vhttp=h2"); options.MASQUE == nil || options.MASQUE.TLS.ECH != nil {
		t.Fatalf("ech=false: %+v", options.MASQUE)
	}
	if options := warpOptions(t, "warp://p1@auto?vhttp=h2"); options.MASQUE.TLS.ECH != nil {
		t.Fatalf("no ech: %+v", options.MASQUE.TLS.ECH)
	}
}

// A masque:// link's ech was sent as raw base64, which the core refuses; ech=0 enabled ECH with "0".
func TestMasqueLinkECH(t *testing.T) {
	out, err := MasqueSingbox(testMasqueLink + "&ech=" + hEscape(hECHConfig))
	if err != nil {
		t.Fatal(err)
	}
	hECHPEM(t, out.Options.(*T.MASQUEOutboundOptions).MASQUEOutboundTLSOptions.ECH)

	options := hMasqueWARP(t, "masque://162.159.198.1:443?sni=consumer-masque.cloudflareclient.com&echConfigList="+hEscape(hECHConfig)+"#keyless")
	hECHPEM(t, options.MASQUE.TLS.ECH)

	if out, err = MasqueSingbox(testMasqueLink + "&ech=0"); err != nil || out.Options.(*T.MASQUEOutboundOptions).MASQUEOutboundTLSOptions.ECH != nil {
		t.Fatalf("ech=0: %v %+v", err, out)
	}
}
