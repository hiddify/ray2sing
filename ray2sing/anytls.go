package ray2sing

import (
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
)

// AnyTLSSingbox parses anytls://password@host:port/?sni=...&insecure=0|1#name
// https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md
func AnyTLSSingbox(anytlsURL string) (*T.Outbound, error) {
	u, err := ParseUrl(anytlsURL, 443)
	if err != nil {
		return nil, err
	}
	decoded := u.Params
	password := u.Username
	if u.Password != "" {
		password += ":" + u.Password
	}
	sni := getOneOfN(decoded, "", "sni", "peer")
	if sni == "" && !isIPOnly(u.Hostname) {
		sni = u.Hostname
	}
	if !isReality(decoded) {
		decoded["security"] = "tls" // always, whatever the link says
	}
	decoded["sni"] = sni
	tls := getTLSOptions(decoded).TLS
	tls.ServerName = sni // no transport here, whose host it could be
	tls.Insecure = linkInsecure(decoded)
	tls.ALPN = nil
	for _, protocol := range strings.Split(decoded["alpn"], ",") {
		if protocol = strings.TrimSpace(protocol); protocol != "" {
			tls.ALPN = append(tls.ALPN, protocol)
		}
	}
	if isReality(decoded) {
		tls.Reality = getRealityOptions(decoded)
	}
	dialer := getDialerOptions(decoded)
	// the anytls outbound refuses tcp_fast_open
	dialer.TCPFastOpen = false
	return &T.Outbound{
		Type: C.TypeAnyTLS,
		Tag:  u.Name,
		Options: &T.AnyTLSOutboundOptions{
			DialerOptions:               dialer,
			ServerOptions:               u.GetServerOption(),
			OutboundTLSOptionsContainer: T.OutboundTLSOptionsContainer{TLS: tls},
			Password:                    password,
		},
	}, nil
}

// writeAnyTLSLink is the other half of AnyTLSSingbox.
func writeAnyTLSLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.AnyTLSOutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := newShareLink("anytls", out.Tag, options.ServerOptions)
	link.user = options.Password
	link.setTLS(options.TLS, options.Server)
	link.setDialer(options.DialerOptions)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
