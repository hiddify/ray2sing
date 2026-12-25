package ray2sing

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/nat64"
	T "github.com/sagernet/sing-box/option"
)

// handshake_via on a warp:// or masque:// link is Aether's --handshake-via: the HTTP/3 handshake
// of the MASQUE tunnel goes through a helper abroad, and the connection then moves to the direct
// line (the MASQUE handshake_detour, the handoff). Cloudflare keeps the exit where the helper is,
// and the traffic goes direct. The value is
//
//   - a two-letter region such as DE: Psiphon in that region (it has to reach the Cloudflare node
//     this line reaches; from Iran, DE does). The scanner then keeps to the ports
//     Psiphon's servers carry, 443 and 8443 (limitHandshakePorts);
//   - a socks5:// (or socks://) or http:// URL: that proxy, which has to carry UDP;
//   - nat64, or nat64:<countries and /96 prefixes> (Aether 2d47330): no helper at all. The
//     handshake goes through a MASQUE tunnel over HTTP/2 that is dialed through a public NAT64
//     abroad, so Cloudflare sees the NAT64's country. A NAT64 is reached over IPv6, which most
//     lines lack, so that tunnel runs inside a short MASQUE tunnel from this line, which WARP
//     gives IPv6. nat64 alone tries the German gateways first, then NL, FI and GB.
//
// The helper becomes outbounds of its own, named after the link and hidden: one for a region or
// a proxy, dialed directly; for nat64 the NAT64 tunnel and the tunnel it is dialed through.

// handshakeNAT64 are the NAT64s a handshake leaves through, in order (Aether 2d47330's
// FOR_HANDSHAKE): the German ones first, because the node the handshake reaches has to be the one
// this line reaches, and the lines this matters for mostly land in Frankfurt.
var handshakeNAT64 = []nat64.Prefix{
	{Country: "DE", Net: mustNAT64Prefix("2001:67c:2960:6464::/96")},
	{Country: "DE", Net: mustNAT64Prefix("2a01:4f8:c2c:123f:64::/96")},
	{Country: "NL", Net: mustNAT64Prefix("2a00:1098:2b::1:0:0/96")},
	{Country: "FI", Net: mustNAT64Prefix("2a01:4f9:c010:3f02:64::/96")},
	{Country: "GB", Net: mustNAT64Prefix("2a00:1098:2c::5:0:0/96")},
}

func mustNAT64Prefix(text string) netip.Prefix {
	prefix, err := nat64.ParsePrefix(text)
	if err != nil {
		panic(err)
	}
	return prefix
}

// handshakeNAT64Spec is the list after nat64 in value, and whether value is nat64 at all.
func handshakeNAT64Spec(value string) (string, bool) {
	word, spec, _ := strings.Cut(strings.TrimSpace(value), ":")
	if !strings.EqualFold(word, "nat64") || strings.HasPrefix(spec, "//") {
		return "", false
	}
	return strings.TrimSpace(spec), true
}

// handshakeNAT64Prefixes are the /96 prefixes spec names: every one of handshakeNAT64 for an empty
// spec or auto, else the comma separated countries (of handshakeNAT64) and /96 prefixes, in order.
func handshakeNAT64Prefixes(spec string) ([]string, error) {
	var picked []string
	add := func(prefix string) {
		for _, known := range picked {
			if known == prefix {
				return
			}
		}
		picked = append(picked, prefix)
	}
	if spec == "" || strings.EqualFold(spec, "auto") {
		for _, prefix := range handshakeNAT64 {
			add(prefix.Net.String())
		}
		return picked, nil
	}
	for _, item := range splitList(spec) {
		if len(item) == 2 && isLetters(item) {
			country := strings.ToUpper(item)
			found := false
			for _, prefix := range handshakeNAT64 {
				if prefix.Country == country {
					add(prefix.Net.String())
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("handshake_via nat64: no known NAT64 in %s, only in DE, NL, FI, GB; name the /96 prefix of one there", country)
			}
			continue
		}
		prefix, err := nat64.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("handshake_via nat64: takes countries such as DE,NL,FI,GB or IPv6 /96 prefixes, not %q", item)
		}
		add(prefix.String())
	}
	if len(picked) == 0 {
		return nil, fmt.Errorf("handshake_via nat64: names no NAT64")
	}
	return picked, nil
}

// handshakeViaLinks are the links of the helper that value names, as a chain: the first is the
// handshake's detour, each one is dialed through the next, and the last directly. It is an error
// for a value that is neither a region, a proxy URL nor nat64. identity is the device id of the
// tunnel's link, which the WARP tunnels of a nat64 helper derive theirs from.
func handshakeViaLinks(value string, name string, identity string) ([]string, error) {
	value = strings.TrimSpace(value)
	if spec, isNAT64 := handshakeNAT64Spec(value); isNAT64 {
		prefixes, err := handshakeNAT64Prefixes(spec)
		if err != nil {
			return nil, err
		}
		if identity == "" {
			// the link's name, as the tunnel itself falls back to its tag: one fixed id would make
			// the helpers of every such link in a profile share one WARP device
			identity = name
		}
		// the tunnel abroad: MASQUE over HTTP/2, dialed to [prefix::peer]:443 through a NAT64
		// (nat64 mode only: a direct dial would put the exit in this country)
		bootstrap := url.URL{Scheme: "warp", User: url.User(identity + "-handshake-nat64"), Host: "auto",
			RawQuery: url.Values{"mode": {"masque"}, "vhttp": {"h2"}, "nat64": {strings.Join(prefixes, ",")}}.Encode(),
			Fragment: name + " handshake"}
		// the short tunnel from this line that carries it over IPv6
		carrier := url.URL{Scheme: "warp", User: url.User(identity + "-handshake-carrier"), Host: "auto",
			RawQuery: url.Values{"mode": {"masque"}, "vhttp": {"h3"}, "opener": {"auto"}}.Encode(),
			Fragment: name + " handshake carrier"}
		return []string{bootstrap.String(), carrier.String()}, nil
	}
	if len(value) == 2 && isLetters(value) {
		return []string{"psiphon://?" + url.Values{"region": {strings.ToUpper(value)}}.Encode() + "#" + url.PathEscape(name+" handshake")}, nil
	}
	proxy, err := url.Parse(value)
	if err != nil || proxy.Host == "" {
		return nil, fmt.Errorf("handshake_via %q is neither a two-letter region such as DE, nor nat64, nor a socks5:// or http:// proxy", value)
	}
	switch strings.ToLower(proxy.Scheme) {
	case "socks5", "socks5h", "socks":
		proxy.Scheme = "socks"
	case "http":
	default:
		return nil, fmt.Errorf("handshake_via %q is neither a two-letter region such as DE, nor nat64, nor a socks5:// or http:// proxy", value)
	}
	proxy.Fragment = name + " handshake"
	return []string{proxy.String()}, nil
}

func isLetters(value string) bool {
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// linkHandshakeVia is the handshake_via of a warp:// or masque:// link, empty for another link,
// and the link's device id.
func linkHandshakeVia(link string) (string, string) {
	lower := strings.ToLower(link)
	if !strings.HasPrefix(lower, "warp://") && !strings.HasPrefix(lower, "masque://") {
		return "", ""
	}
	u, err := ParseUrl(link, 0)
	if err != nil {
		return "", ""
	}
	return strings.TrimSpace(u.Params[normalizeStr("handshake_via")]), u.Username
}

// setHandshakeDetour makes the MASQUE tunnel of outend hand its HTTP/3 connections off from tag.
// It fails for a link without a MASQUE tunnel over HTTP/3.
func setHandshakeDetour(outend *OutEnd, tag string) error {
	if outend.endpoint != nil {
		options, ok := outend.endpoint.Options.(*T.WARPEndpointOptions)
		if !ok || options.MASQUE == nil || options.Mode == "wg" || options.Mode == "awg" || strings.EqualFold(options.MASQUE.VHTTP, "h2") || options.MASQUE.UseIPv6 {
			return fmt.Errorf("handshake_via hands an HTTP/3 connection over to this line: it needs MASQUE over HTTP/3 and IPv4")
		}
		options.MASQUE.HandshakeDetour = tag
		return nil
	}
	if outend.outbound != nil {
		options, ok := outend.outbound.Options.(*T.MASQUEOutboundOptions)
		if !ok || strings.EqualFold(options.VHTTP, "h2") || options.UseIPv6 {
			return fmt.Errorf("handshake_via hands an HTTP/3 connection over to this line: it needs MASQUE over HTTP/3 and IPv4")
		}
		options.HandshakeDetour = tag
		return nil
	}
	return fmt.Errorf("handshake_via needs a MASQUE tunnel")
}

// handshakeHelpers are the hidden outbounds and endpoints of the helper via names for the tunnel
// of outend, tagged with counter onwards, and the tag of the one the handshake goes through. Each
// is dialed through the next, the last directly.
func handshakeHelpers(via string, identity string, outend *OutEnd, counter *int) ([]T.Outbound, []T.Endpoint, string, error) {
	name := "MASQUE"
	if outend.endpoint != nil && outend.endpoint.Tag != "" {
		name = outend.endpoint.Tag
	} else if outend.outbound != nil && outend.outbound.Tag != "" {
		name = outend.outbound.Tag
	}
	links, err := handshakeViaLinks(via, name, identity)
	if err != nil {
		return nil, nil, "", err
	}
	helpers := make([]*OutEnd, len(links))
	for i, link := range links {
		helper, err := processSingleConfig(link, false)
		if err != nil {
			return nil, nil, "", fmt.Errorf("handshake_via: %w", err)
		}
		helpers[i] = helper
	}
	var outbounds []T.Outbound
	var endpoints []T.Endpoint
	detour, first := "", ""
	for i := len(helpers) - 1; i >= 0; i-- {
		helper := helpers[i]
		var tag *string
		var options any
		switch {
		case helper.outbound != nil:
			tag, options = &helper.outbound.Tag, helper.outbound.Options
		case helper.endpoint != nil:
			tag, options = &helper.endpoint.Tag, helper.endpoint.Options
		default:
			return nil, nil, "", fmt.Errorf("handshake_via %q gives no outbound", via)
		}
		*tag += " §hide§ § " + strconv.Itoa(*counter) // a helper of the tunnel, not a proxy to pick
		*counter++
		if detour != "" {
			if dialerOpt, ok := options.(T.DialerOptionsWrapper); ok {
				d := dialerOpt.TakeDialerOptions()
				d.Detour = T.OutboundReference{Tag: detour}
				dialerOpt.ReplaceDialerOptions(d)
			}
			if helper.endpoint != nil && helper.endpoint.Type == C.TypeWARP {
				warpBehindDetour(helper.endpoint)
			}
		}
		detour, first = *tag, *tag
		if helper.outbound != nil {
			outbounds = append(outbounds, *helper.outbound)
		} else {
			endpoints = append(endpoints, *helper.endpoint)
		}
	}
	return outbounds, endpoints, first, nil
}

// psiphonMASQUEPorts are the UDP ports of WARP's MASQUE endpoints that Psiphon's servers carry;
// they drop the others (500, 1701, 4443, 4500, 8095), and a handshake there gets no answer.
var psiphonMASQUEPorts = []uint16{443, 8443}

// limitHandshakePorts keeps the scanner of outend's tunnel to the ports the helper via carries.
// The scanner probes from this line, so it would settle on ports the handshake cannot use. Ports
// the link names itself, and auto mode, whose scanner looks for WireGuard too, are left alone.
func limitHandshakePorts(outend *OutEnd, via string) {
	if len(via) != 2 || !isLetters(via) { // only a region is Psiphon
		return
	}
	var scanner *T.WARPScannerOptions
	if outend.endpoint != nil {
		if options, ok := outend.endpoint.Options.(*T.WARPEndpointOptions); ok && options.Mode == "masque" && options.ServerPort == 0 {
			scanner = options.Scanner
		}
	} else if outend.outbound != nil {
		if options, ok := outend.outbound.Options.(*T.MASQUEOutboundOptions); ok {
			scanner = options.Scanner
		}
	}
	if scanner != nil && len(scanner.Ports) == 0 {
		scanner.Ports = append(scanner.Ports, psiphonMASQUEPorts...)
	}
}
