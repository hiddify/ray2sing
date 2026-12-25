package ray2sing_test

import (
	"context"
	"strings"
	"testing"

	"github.com/hiddify/ray2sing/ray2sing"
	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
)

func parseAether(t *testing.T, link string) *T.Options {
	t.Helper()
	options, err := ray2sing.Ray2SingboxOptions(context.Background(), link, false)
	if err != nil {
		t.Fatal(err)
	}
	return options
}

func warpOf(t *testing.T, endpoint T.Endpoint) *T.WARPEndpointOptions {
	t.Helper()
	if endpoint.Type != C.TypeWARP {
		t.Fatalf("not a warp endpoint: %+v", endpoint)
	}
	return endpoint.Options.(*T.WARPEndpointOptions)
}

// WireGuard over MASQUE: the WireGuard hop runs through the MASQUE one, which is at the link's outer
// endpoint over HTTP/2 with Aether's server name.
func TestAetherWgOverMasque(t *testing.T) {
	options := parseAether(t, "aether://?protocol=wg-over-masque&scan=balanced&ip=v4&transport=h2&outer=1.1.1.1%3A443#Not%20YouTube%20")
	if len(options.Endpoints) != 2 || len(options.Outbounds) != 0 {
		t.Fatalf("endpoints %+v outbounds %+v", options.Endpoints, options.Outbounds)
	}
	outer, inner := warpOf(t, options.Endpoints[0]), warpOf(t, options.Endpoints[1])
	if outer.Mode != "masque" || outer.Server != "1.1.1.1" || outer.ServerPort != 443 || outer.MASQUE.VHTTP != "h2" ||
		outer.MASQUE.ServerName != "www.cloudflare.com" || outer.Detour.Tag != "" {
		t.Fatalf("outer %+v %+v", outer, outer.MASQUE)
	}
	if inner.Mode != "wg" || inner.Server != "" || inner.Detour.Tag != options.Endpoints[0].Tag || inner.Scanner.Enabled {
		t.Fatalf("inner %+v", inner)
	}
	if !strings.HasPrefix(options.Endpoints[0].Tag, "Not YouTube") || outer.UniqueIdentifier == inner.UniqueIdentifier ||
		!strings.HasPrefix(outer.UniqueIdentifier, "aether-") {
		t.Fatalf("tags %q %q ids %q %q", options.Endpoints[0].Tag, options.Endpoints[1].Tag, outer.UniqueIdentifier, inner.UniqueIdentifier)
	}
}

func TestAetherSingleHops(t *testing.T) {
	options := parseAether(t, "aether://188.114.99.93:891?protocol=wg&scan=balanced&ip=v4#A10\n"+
		"aether://162.159.198.2:443?protocol=masque&scan=balanced&ip=v4&transport=h2&sni=consumer-masque.cloudflareclient.com&fragment=1#A11\n"+
		"aether://?scan=turbo&noize=off#scan")
	if len(options.Endpoints) != 3 {
		t.Fatalf("endpoints %+v", options.Endpoints)
	}
	wg, masque, scan := warpOf(t, options.Endpoints[0]), warpOf(t, options.Endpoints[1]), warpOf(t, options.Endpoints[2])
	if wg.Mode != "wg" || wg.Server != "188.114.99.93" || wg.ServerPort != 891 {
		t.Fatalf("wg %+v", wg)
	}
	if masque.Mode != "masque" || masque.ServerPort != 443 || masque.MASQUE.ServerName != "consumer-masque.cloudflareclient.com" || !masque.MASQUE.TLS.Fragment {
		t.Fatalf("masque %+v %+v", masque, masque.MASQUE)
	}
	if scan.Mode != "wg" || scan.Server != "" || !scan.Scanner.Enabled || scan.Scanner.SearchNoise || scan.Scanner.Count != 16 {
		t.Fatalf("scan %+v %+v", scan, scan.Scanner)
	}
}

func TestAetherTwoHops(t *testing.T) {
	options := parseAether(t, "aether://?protocol=gool&outer=188.114.97.1%3A4500&inner=162.159.195.117%3A864#gool\n"+
		"aether://?protocol=mim&transport=h2&outer=162.159.198.234%3A443&inner=162.159.198.18%3A443#mim")
	if len(options.Endpoints) != 4 {
		t.Fatalf("endpoints %+v", options.Endpoints)
	}
	gOuter, gInner := warpOf(t, options.Endpoints[0]), warpOf(t, options.Endpoints[1])
	if gOuter.Mode != "wg" || gOuter.Server != "188.114.97.1" || gInner.Mode != "wg" || gInner.Server != "162.159.195.117" ||
		gInner.ServerPort != 864 || gInner.Detour.Tag != options.Endpoints[0].Tag {
		t.Fatalf("gool %+v %+v", gOuter, gInner)
	}
	mOuter, mInner := warpOf(t, options.Endpoints[2]), warpOf(t, options.Endpoints[3])
	if mOuter.Mode != "masque" || mInner.Mode != "masque" || mInner.Server != "162.159.198.18" || mInner.Detour.Tag != options.Endpoints[2].Tag {
		t.Fatalf("mim %+v %+v", mOuter, mInner)
	}
}

func TestAetherCarriers(t *testing.T) {
	// psiphon inside WARP: psiphon dials through the warp endpoint
	options := parseAether(t, "aether://188.114.99.59:1180?protocol=wg&psiphon=chain&psiphon_mode=auto&region=FI#A13")
	if len(options.Outbounds) != 1 || len(options.Endpoints) != 1 || options.Outbounds[0].Type != C.TypePsiphon {
		t.Fatalf("%+v %+v", options.Outbounds, options.Endpoints)
	}
	psiphon := options.Outbounds[0].Options.(*T.PsiphonOutboundOptions)
	if psiphon.EgressRegion != "FI" || psiphon.Detour.Tag != options.Endpoints[0].Tag {
		t.Fatalf("psiphon %+v", psiphon)
	}

	// WARP through tor: MASQUE over HTTP/2, dialled through tor
	options = parseAether(t, "aether://162.159.198.248:443?protocol=masque&tor=reverse#A4")
	if len(options.Outbounds) != 1 || options.Outbounds[0].Type != C.TypeTor {
		t.Fatalf("%+v", options.Outbounds)
	}
	warp := warpOf(t, options.Endpoints[0])
	if warp.Detour.Tag != options.Outbounds[0].Tag || warp.MASQUE.VHTTP != "h2" {
		t.Fatalf("warp %+v", warp)
	}

	options = parseAether(t, "aether://?protocol=wg&tor=only&tor_bridges=auto#A8")
	if len(options.Outbounds) != 1 || len(options.Endpoints) != 0 || options.Outbounds[0].Type != C.TypeTor {
		t.Fatalf("%+v %+v", options.Outbounds, options.Endpoints)
	}
}

func TestAetherRefused(t *testing.T) {
	for _, link := range []string{
		"aether://?protocol=wg&tor=reverse#wg-through-tor",
		"aether://?protocol=nope#unknown",
		"aether://?protocol=masque&tor=chain&psiphon=chain#both-inside",
	} {
		if _, err := ray2sing.Ray2SingboxOptions(context.Background(), link, false); err == nil {
			t.Errorf("%s: no error", link)
		}
	}
}

// Aether 2.5's sni takes a list, auto, none and *.domain names: the first name is the server name,
// the others are searched after it, none sends no name (and keeps fragment off), and auto (or no
// sni) is Aether's own list. Before, the value was copied as one literal server name.
func TestAetherSNIList(t *testing.T) {
	options := parseAether(t, "aether://162.159.198.2:443?protocol=masque&transport=h2&sni=a.example.com,*.b.example.com#list\n"+
		"aether://162.159.198.2:443?protocol=masque&transport=h2&sni=none,a.example.com&fragment=1#none\n"+
		"aether://162.159.198.2:443?protocol=masque&sni=auto#auto")
	list, none, auto := warpOf(t, options.Endpoints[0]), warpOf(t, options.Endpoints[1]), warpOf(t, options.Endpoints[2])
	if list.MASQUE.ServerName != "a.example.com" || len(list.MASQUE.ServerNames) != 1 || list.MASQUE.ServerNames[0] != "*.b.example.com" ||
		list.MASQUE.TLS.DisableSNI {
		t.Fatalf("list %+v", list.MASQUE)
	}
	if !none.MASQUE.TLS.DisableSNI || none.MASQUE.ServerName != "" || len(none.MASQUE.ServerNames) != 1 || none.MASQUE.TLS.Fragment {
		t.Fatalf("none %+v", none.MASQUE)
	}
	if auto.MASQUE.ServerName != "www.cloudflare.com" || len(auto.MASQUE.ServerNames) != 7 {
		t.Fatalf("auto %+v", auto.MASQUE)
	}
}

// An aether:// MASQUE hop sends Aether's opener ahead of HTTP/3 and checks that data flows, as
// Aether does by default; HTTP/2 has no opener.
func TestAetherOpenerAndDataCheck(t *testing.T) {
	options := parseAether(t, "aether://?protocol=masque#h3\n"+
		"aether://?protocol=masque&transport=h2&opener=off&data_check=0#h2\n"+
		"aether://?protocol=masque&opener=stun#stun")
	h3, h2, stun := warpOf(t, options.Endpoints[0]), warpOf(t, options.Endpoints[1]), warpOf(t, options.Endpoints[2])
	if h3.MASQUE.Opener != "auto" || h3.MASQUE.DataCheck == nil || !h3.MASQUE.DataCheck.Enabled {
		t.Fatalf("h3 %+v", h3.MASQUE)
	}
	if h2.MASQUE.Opener != "" || h2.MASQUE.DataCheck == nil || h2.MASQUE.DataCheck.Enabled {
		t.Fatalf("h2 %+v", h2.MASQUE)
	}
	if stun.MASQUE.Opener != "stun" {
		t.Fatalf("stun %+v", stun.MASQUE)
	}
}

// scan=stealth is the scanner's stealth mode; MASQUE over IPv6 keeps the endpoint's own IPv6
// ranges, where before HTTP/3 got the HTTP/2 /64, in which only ::1 and ::2 answer QUIC.
func TestAetherStealthAndIPv6Ranges(t *testing.T) {
	options := parseAether(t, "aether://?protocol=masque&scan=stealth&ip=v6#m\n"+
		"aether://?protocol=wg&ip=v6#w")
	masque, wg := warpOf(t, options.Endpoints[0]), warpOf(t, options.Endpoints[1])
	if masque.Scanner.Mode != T.WARPScanModeStealth || len(masque.Scanner.CIDRs) != 0 || !masque.MASQUE.UseIPv6 {
		t.Fatalf("masque %+v", masque.Scanner)
	}
	if len(wg.Scanner.CIDRs) != 2 {
		t.Fatalf("wg %+v", wg.Scanner)
	}
}

// wg-over-masque dials its WireGuard hop through a public NAT64, as Aether's gool does (nat64=auto
// by default); nat64=off turns it off and a country list keeps to those NAT64s.
func TestAetherWgOverMasqueNAT64(t *testing.T) {
	options := parseAether(t, "aether://?protocol=wg-over-masque&outer=1.1.1.1%3A443#a\n"+
		"aether://?protocol=wg-over-masque&nat64=off#b\n"+
		"aether://?protocol=wg-over-masque&nat64=NL,GB#c\n"+
		"aether://?protocol=wg#d")
	auto, off, countries, plain := warpOf(t, options.Endpoints[1]), warpOf(t, options.Endpoints[3]), warpOf(t, options.Endpoints[5]), warpOf(t, options.Endpoints[6])
	if auto.NAT64 == nil || auto.NAT64.Mode != "auto" {
		t.Fatalf("auto %+v", auto.NAT64)
	}
	if off.NAT64 != nil {
		t.Fatalf("off %+v", off.NAT64)
	}
	if countries.NAT64 == nil || countries.NAT64.Mode != "only" || len(countries.NAT64.Countries) != 2 {
		t.Fatalf("countries %+v", countries.NAT64)
	}
	if plain.NAT64 != nil {
		t.Fatalf("wg %+v", plain.NAT64)
	}
}

// MASQUE in MASQUE takes nat64 for its inner hop when the link names it (#235), and not by default.
func TestAetherMimNAT64(t *testing.T) {
	options := parseAether(t, "aether://?protocol=mim#a\n"+
		"aether://?protocol=mim&nat64=GB#b")
	plain, named := warpOf(t, options.Endpoints[1]), warpOf(t, options.Endpoints[3])
	if plain.Mode != "masque" || plain.NAT64 != nil {
		t.Fatalf("mim without nat64 %+v %+v", plain, plain.NAT64)
	}
	if named.Mode != "masque" || named.Detour.Tag == "" || named.NAT64 == nil || named.NAT64.Mode != "only" ||
		len(named.NAT64.Countries) != 1 || named.NAT64.Countries[0] != "GB" {
		t.Fatalf("mim nat64=GB %+v %+v", named, named.NAT64)
	}
	if outer := warpOf(t, options.Endpoints[2]); outer.NAT64 != nil {
		t.Fatalf("outer hop %+v", outer.NAT64)
	}
}

// handshake_via (Aether's --handshake-via): the outer MASQUE hop makes its handshake through a
// hidden helper, Psiphon in the region or the proxy; gool's NAT64 is then off unless named.
func TestAetherHandshakeVia(t *testing.T) {
	options := parseAether(t, "aether://?protocol=masque&handshake_via=de#a\n"+
		"aether://?protocol=wg-over-masque&handshake_via=socks5://10.0.0.1:1080#b")
	if len(options.Outbounds) != 2 || len(options.Endpoints) != 3 {
		t.Fatalf("outbounds %+v endpoints %+v", options.Outbounds, options.Endpoints)
	}
	psiphon, socks := options.Outbounds[0], options.Outbounds[1]
	if psiphon.Type != C.TypePsiphon || !strings.Contains(psiphon.Tag, "§hide§") {
		t.Fatalf("psiphon helper %+v", psiphon)
	}
	if region := psiphon.Options.(*T.PsiphonOutboundOptions).EgressRegion; region != "DE" {
		t.Fatalf("psiphon region %q", region)
	}
	if socks.Type != C.TypeSOCKS || !strings.Contains(socks.Tag, "§hide§") {
		t.Fatalf("socks helper %+v", socks)
	}
	masque := warpOf(t, options.Endpoints[0])
	if masque.MASQUE.HandshakeDetour != psiphon.Tag || masque.Detour.Tag != "" {
		t.Fatalf("masque %+v", masque.MASQUE)
	}
	outer, inner := warpOf(t, options.Endpoints[1]), warpOf(t, options.Endpoints[2])
	if outer.MASQUE.HandshakeDetour != socks.Tag {
		t.Fatalf("gool outer %+v", outer.MASQUE)
	}
	if inner.NAT64 != nil || inner.Mode != "wg" || inner.MASQUE != nil && inner.MASQUE.HandshakeDetour != "" {
		t.Fatalf("gool inner %+v", inner)
	}
}

func TestAetherHandshakeViaRefused(t *testing.T) {
	for _, link := range []string{
		"aether://?protocol=wg&handshake_via=DE#wg",
		"aether://?protocol=masque&transport=h2&handshake_via=DE#h2",
		"aether://?protocol=masque&ip=v6&handshake_via=DE#v6",
		"aether://?protocol=masque&handshake_via=Germany#name",
		"aether://?protocol=masque&handshake_via=ftp://1.2.3.4#ftp",
	} {
		if _, err := ray2sing.Ray2SingboxOptions(context.Background(), link, false); err == nil {
			t.Errorf("%s: accepted", link)
		}
	}
}

// handshake_via on a warp:// link, as on the hop of an aether:// one.
func TestWarpHandshakeVia(t *testing.T) {
	options := parseAether(t, "warp://x@auto?mode=masque&vhttp=h3&handshake_via=http://user:pw@10.0.0.2:8080#w")
	if len(options.Outbounds) != 1 || options.Outbounds[0].Type != C.TypeHTTP {
		t.Fatalf("outbounds %+v", options.Outbounds)
	}
	if warp := warpOf(t, options.Endpoints[0]); warp.MASQUE.HandshakeDetour != options.Outbounds[0].Tag {
		t.Fatalf("warp %+v", warp.MASQUE)
	}
	// no other masque parameter: handshake_via alone brings the masque block
	options = parseAether(t, "warp://x@auto?mode=masque&handshake_via=DE#w")
	if warp := warpOf(t, options.Endpoints[0]); warp.MASQUE == nil || warp.MASQUE.HandshakeDetour != options.Outbounds[0].Tag {
		t.Fatalf("warp without vhttp %+v", warp.MASQUE)
	}
	for _, link := range []string{
		"warp://x@auto?mode=wg&vhttp=h3&handshake_via=DE#wg",
		"aether://?protocol=masque&psiphon=chain&handshake_via=DE#psiphon",
	} {
		if _, err := ray2sing.Ray2SingboxOptions(context.Background(), link, false); err == nil {
			t.Errorf("%s: accepted", link)
		}
	}
}

// handshake_via=nat64 (Aether 2d47330): no helper; the handshake goes through a hidden MASQUE
// tunnel over HTTP/2 dialed through a public NAT64, which runs inside a hidden MASQUE tunnel from
// this line that carries its IPv6.
func TestHandshakeViaNAT64(t *testing.T) {
	options := parseAether(t, "warp://x@auto?mode=masque&handshake_via=nat64#w")
	if len(options.Outbounds) != 0 || len(options.Endpoints) != 3 {
		t.Fatalf("outbounds %+v endpoints %+v", options.Outbounds, options.Endpoints)
	}
	carrierEndpoint, bootstrapEndpoint := options.Endpoints[0], options.Endpoints[1]
	carrier, bootstrap, tunnel := warpOf(t, carrierEndpoint), warpOf(t, bootstrapEndpoint), warpOf(t, options.Endpoints[2])
	if !strings.Contains(carrierEndpoint.Tag, "§hide§") || !strings.Contains(bootstrapEndpoint.Tag, "§hide§") {
		t.Fatalf("helpers not hidden: %q %q", carrierEndpoint.Tag, bootstrapEndpoint.Tag)
	}
	if tunnel.MASQUE.HandshakeDetour != bootstrapEndpoint.Tag || tunnel.Detour.Tag != "" {
		t.Fatalf("tunnel %+v", tunnel.MASQUE)
	}
	if bootstrap.Detour.Tag != carrierEndpoint.Tag || bootstrap.Mode != "masque" || bootstrap.MASQUE.VHTTP != "h2" {
		t.Fatalf("bootstrap %+v %+v", bootstrap, bootstrap.MASQUE)
	}
	if bootstrap.NAT64 == nil || bootstrap.NAT64.Mode != "only" || len(bootstrap.NAT64.Prefixes) != 5 ||
		bootstrap.NAT64.Prefixes[0] != "2001:67c:2960:6464::/96" || bootstrap.NAT64.Prefixes[4] != "2a00:1098:2c::5:0:0/96" {
		t.Fatalf("bootstrap nat64 %+v", bootstrap.NAT64)
	}
	if bootstrap.Scanner != nil && bootstrap.Scanner.Enabled {
		t.Fatalf("bootstrap scans behind its detour")
	}
	if carrier.Detour.Tag != "" || carrier.Mode != "masque" || carrier.MASQUE.VHTTP != "h3" || carrier.NAT64 != nil {
		t.Fatalf("carrier %+v %+v", carrier, carrier.MASQUE)
	}
	if carrier.UniqueIdentifier == bootstrap.UniqueIdentifier || carrier.UniqueIdentifier == tunnel.UniqueIdentifier {
		t.Fatalf("devices shared: %q %q %q", carrier.UniqueIdentifier, bootstrap.UniqueIdentifier, tunnel.UniqueIdentifier)
	}

	// two links without a device id: their helpers are not one WARP device
	two := parseAether(t, "warp://auto?mode=masque&handshake_via=nat64#a\nwarp://auto?mode=masque&handshake_via=nat64#b")
	ids := map[string]bool{}
	for _, endpoint := range two.Endpoints {
		if strings.Contains(endpoint.Tag, "§hide§") {
			ids[warpOf(t, endpoint).UniqueIdentifier] = true
		}
	}
	if len(two.Endpoints) != 6 || len(ids) != 4 {
		t.Fatalf("helpers share a device: %d endpoints, ids %v", len(two.Endpoints), ids)
	}

	// countries and prefixes, in order and once each
	options = parseAether(t, "aether://?protocol=mim&handshake_via=nat64:gb,DE,2a00:1098:2c::5:0:0/96#a")
	named := warpOf(t, options.Endpoints[1]).NAT64
	if want := []string{"2a00:1098:2c::5:0:0/96", "2001:67c:2960:6464::/96", "2a01:4f8:c2c:123f:64::/96"}; named == nil || strings.Join(named.Prefixes, " ") != strings.Join(want, " ") {
		t.Fatalf("named nat64 %+v", named)
	}
	// with psiphon=chain: no Psiphon of its own, so it is allowed
	parseAether(t, "aether://?protocol=masque&psiphon=chain&handshake_via=nat64#p")

	for _, link := range []string{
		"warp://x@auto?mode=masque&handshake_via=nat64:FR#fr",
		"warp://x@auto?mode=masque&handshake_via=nat64:x#x",
		"warp://x@auto?mode=masque&handshake_via=nat64:2001:db8::/64#len",
		"warp://x@auto?mode=wg&handshake_via=nat64#wg",
		"aether://?protocol=masque&transport=h2&handshake_via=nat64#h2",
	} {
		if _, err := ray2sing.Ray2SingboxOptions(context.Background(), link, false); err == nil {
			t.Errorf("%s: accepted", link)
		}
	}
}

// ifpm and its count, size and delay choose the noise of the WireGuard hop the network sees; the
// inner hop has none of its own, noize=off wins, and without them the noise is searched as before.
func TestAetherNoise(t *testing.T) {
	const noise = "&ifpm=sip&ifp=3-7&ifps=20-90&ifpd=1-4"
	options := parseAether(t, "aether://?protocol=gool"+noise+"#gool\n"+
		"aether://?protocol=wg&noize=off"+noise+"#off\n"+
		"aether://?protocol=wg#auto")
	if len(options.Endpoints) != 4 {
		t.Fatalf("endpoints %+v", options.Endpoints)
	}
	outer, inner := warpOf(t, options.Endpoints[0]), warpOf(t, options.Endpoints[1])
	packet := outer.Noise.FakePacket
	if !packet.Enabled || len(packet.Packets) == 0 || packet.Count.From != 3 || packet.Count.To != 7 ||
		packet.Size.To != 90 || packet.Delay.To != 4 || !outer.Scanner.SearchNoise {
		t.Fatalf("outer noise %+v", packet)
	}
	if inner.Noise.FakePacket.Enabled {
		t.Fatalf("inner noise %+v", inner.Noise.FakePacket)
	}
	if off := warpOf(t, options.Endpoints[2]); off.Noise.FakePacket.Enabled || off.Scanner.SearchNoise {
		t.Fatalf("off %+v %+v", off.Noise.FakePacket, off.Scanner)
	}
	if auto := warpOf(t, options.Endpoints[3]); auto.Noise.FakePacket.Enabled || !auto.Scanner.SearchNoise {
		t.Fatalf("auto %+v %+v", auto.Noise.FakePacket, auto.Scanner)
	}
}
