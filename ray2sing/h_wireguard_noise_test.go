package ray2sing

import (
	"testing"

	"github.com/sagernet/sing-box/hiddify/finalmask"
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-wireguard/hiddify"
)

// Xray WARP links: wnoise=random is plain random bytes, wnoise=quic QUIC Initials. Both were mapped
// to a mode the WireGuard device does not know, so it sent random packets after a header.
func TestWireGuardXrayNoise(t *testing.T) {
	random := getWireGuardNoise(map[string]string{"wnoise": "random", "wnoisecount": "5", "wpayloadsize": "5-10", "wnoisedelay": "2-5"}, false)
	fake := random.FakePacket
	if !fake.Enabled || fake.Mode != hiddify.NoiseModeRaw || fake.Count != (hiddify.Range{From: 5, To: 5}) || fake.Size != (hiddify.Range{From: 5, To: 10}) || fake.Delay != (hiddify.Range{From: 2, To: 5}) {
		t.Fatalf("wnoise=random: %+v", fake)
	}
	quic := getWireGuardNoise(map[string]string{"wnoise": "quic", "wnoisecount": "2-4"}, false)
	if quic.FakePacket.Mode != hiddify.NoiseModeQUIC {
		t.Fatalf("wnoise=quic: %+v", quic.FakePacket)
	}
	if mode := defaultWireguardNoiseOptions().FakePacket.Mode; mode != "" {
		t.Fatalf("default noise mode %q is not a mode", mode)
	}
}

// The kinds of GFW-knocker's wnoise that WireGuard's own noise does not have were not known: fake packets of another kind
// went out in their place
// (hiddify-core#317).
func TestWireGuardStreamNoise(t *testing.T) {
	const link = "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D@192.0.2.1:2408?publickey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D&address=172.16.0.2/32"
	for query, want := range map[string]string{
		"&wnoise=rtp": `{"noise":[{"count":"1-2","delay":"5-10","gen":"rtp"}]}`,
		"&wnoise=srtp&wnoisecount=15&wnoisedelay=1-3&wpayloadsize=1-8": `{"noise":[{"count":"15-15","delay":"1-3","gen":"srtp"}]}`,
		"&wnoise=rtp&wnoisecount=60-90":                                `{"noise":[{"count":"50-50","delay":"5-10","gen":"rtp"}]}`,
		"&wnoise=QuicV1&wpayloadsize=20":                               `{"noise":[{"count":"1-2","delay":"5-10","gen":"quicv1","rand":"20-20"}]}`,
		"&wnoise=quicinit":                                             `{"noise":[{"count":"1-2","delay":"5-10","gen":"quicinit"}]}`,
		"&wnoise=dc0":                                                  `{"noise":[{"count":"1-2","delay":"5-10","packet":"\u003cb 0xdc00\u003e\u003cr 5-10\u003e","type":"exp"}]}`,
		"&wnoise=stun&wnoisecount=3":                                   "",
		"&wnoise=rtp&fm=" + `%7B%22udp%22%3A%5B%7B%22type%22%3A%22salamander%22%2C%22settings%22%3A%7B%22password%22%3A%22p%22%7D%7D%5D%7D`: `{"password":"p"}`,
	} {
		options, err := Ray2SingboxOptions(t.Context(), link+query+"#a", false)
		if err != nil {
			t.Fatal(query, err)
		}
		endpoint := options.Endpoints[0].Options.(*T.WireGuardEndpointOptions)
		if want == "" {
			if endpoint.FinalMask != nil || endpoint.Noise.FakePacket.Mode != "stun" {
				t.Errorf("%s: %+v", query, endpoint)
			}
			continue
		}
		if endpoint.Noise.FakePacket.Enabled || endpoint.FinalMask == nil || len(endpoint.FinalMask.UDP) != 1 || string(endpoint.FinalMask.UDP[0].Settings) != want {
			t.Errorf("%s: %+v %+v", query, endpoint.FinalMask, endpoint.Noise)
			continue
		}
		if _, err := finalmask.Build(endpoint.FinalMask); err != nil {
			t.Error(query, err)
		}
	}
}

// wrotation of a link was dropped, as fp and wnoise of a masque:// one (hiddify-core#317).
func TestKnockerNamesInLinks(t *testing.T) {
	const wireGuard = "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D@192.0.2.1:2408?publickey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D&address=172.16.0.2/32"
	for query, want := range map[string]struct {
		packets int
		wrong   bool
	}{
		"": {}, "&wrotation=500": {packets: 500}, "&port_rotation=500": {packets: 500}, "&wrotation=0": {},
		"&wrotation=x": {wrong: true}, "&wrotation=-5": {wrong: true}, "&wrotation=500&jc=3&jmin=5&jmax=9": {wrong: true},
	} {
		options, err := Ray2SingboxOptions(t.Context(), wireGuard+query+"#a", false)
		if err != nil {
			t.Fatal(query, err)
		}
		dialer := options.Endpoints[0].Options.(T.DialerOptionsWrapper).TakeDialerOptions()
		if (len(dialer.FieldErrors) > 0) != want.wrong {
			t.Errorf("%s: %+v", query, dialer.FieldErrors)
		}
		if endpoint, isWireGuard := options.Endpoints[0].Options.(*T.WireGuardEndpointOptions); isWireGuard && endpoint.PortRotation != want.packets {
			t.Errorf("%s: %d", query, endpoint.PortRotation)
		}
	}

	const masque = "masque://AAAA@192.0.2.1:443?transport=h2&sni=example.com&pin=00"
	for query, want := range map[string][2]string{
		"":                           {"", ""},
		"&fp=firefox":                {"firefox", ""},
		"&fp=nobrowser":              {"chrome", ""}, // as for any link
		"&wnoise=stun&wnoisecount=3": {"", `{"noise":[{"count":"3-3","delay":"5-10","gen":"stun"}]}`},
		"&wnoise=random":             {"", `{"noise":[{"count":"1-2","delay":"5-10","rand":"5-10"}]}`},
		"&wnoise=none":               {"", ""},
	} {
		options, err := Ray2SingboxOptions(t.Context(), masque+query+"#a", false)
		if err != nil {
			t.Fatal(query, err)
		}
		outbound := options.Outbounds[0].Options.(*T.MASQUEOutboundOptions)
		mask := ""
		if outbound.FinalMask != nil {
			mask = string(outbound.FinalMask.UDP[0].Settings)
			if _, err := finalmask.Build(outbound.FinalMask); err != nil {
				t.Error(query, err)
			}
		}
		if outbound.MASQUEOutboundTLSOptions.Fingerprint != want[0] || mask != want[1] {
			t.Errorf("%s: %q %q", query, outbound.MASQUEOutboundTLSOptions.Fingerprint, mask)
		}
	}
}
