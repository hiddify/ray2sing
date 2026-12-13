package ray2sing

import (
	"fmt"
	"net/url"
	"strings"

	T "github.com/sagernet/sing-box/option"
)

// handshake_via on a warp:// or masque:// link is Aether's --handshake-via: the HTTP/3 handshake
// of the MASQUE tunnel goes through a helper abroad, and the connection then moves to the direct
// line (the MASQUE handshake_detour, the handoff). Cloudflare keeps the exit where the helper is,
// and the traffic goes direct. The value is
//
//   - a two-letter region such as DE: Psiphon in that region (it has to reach the Cloudflare node
//     this line reaches; from Iran, DE does);
//   - a socks5:// (or socks://) or http:// URL: that proxy, which has to carry UDP.
//
// The helper becomes an outbound of its own, dialed directly, named after the link and hidden.

// handshakeViaLink is the link of the helper that value names, or an error for a value that is
// neither a region nor a proxy URL.
func handshakeViaLink(value string, name string) (string, error) {
	value = strings.TrimSpace(value)
	if len(value) == 2 && isLetters(value) {
		return "psiphon://?" + url.Values{"region": {strings.ToUpper(value)}}.Encode() + "#" + url.PathEscape(name+" handshake"), nil
	}
	proxy, err := url.Parse(value)
	if err != nil || proxy.Host == "" {
		return "", fmt.Errorf("handshake_via %q is neither a two-letter region such as DE nor a socks5:// or http:// proxy", value)
	}
	switch strings.ToLower(proxy.Scheme) {
	case "socks5", "socks5h", "socks":
		proxy.Scheme = "socks"
	case "http":
	default:
		return "", fmt.Errorf("handshake_via %q is neither a two-letter region such as DE nor a socks5:// or http:// proxy", value)
	}
	proxy.Fragment = name + " handshake"
	return proxy.String(), nil
}

func isLetters(value string) bool {
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// linkHandshakeVia is the handshake_via of a warp:// or masque:// link, empty for another link.
func linkHandshakeVia(link string) string {
	lower := strings.ToLower(link)
	if !strings.HasPrefix(lower, "warp://") && !strings.HasPrefix(lower, "masque://") {
		return ""
	}
	u, err := ParseUrl(link, 0)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(u.Params[normalizeStr("handshake_via")])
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

// handshakeHelper is the outbound of the helper via names for the tunnel of outend.
func handshakeHelper(via string, outend *OutEnd) (*T.Outbound, error) {
	name := "MASQUE"
	if outend.endpoint != nil && outend.endpoint.Tag != "" {
		name = outend.endpoint.Tag
	} else if outend.outbound != nil && outend.outbound.Tag != "" {
		name = outend.outbound.Tag
	}
	link, err := handshakeViaLink(via, name)
	if err != nil {
		return nil, err
	}
	helper, err := processSingleConfig(link, false)
	if err != nil {
		return nil, fmt.Errorf("handshake_via: %w", err)
	}
	if helper.outbound == nil {
		return nil, fmt.Errorf("handshake_via %q gives no outbound", via)
	}
	helper.outbound.Tag += " §hide§" // a helper of the tunnel, not a proxy to pick
	return helper.outbound, nil
}
