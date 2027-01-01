package ray2sing

import (
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
)

// JuicitySingbox reads a juicity:// link, as `juicity-server generate-sharelink` writes it:
// juicity://<uuid>:<password>@<host>:<port>?congestion_control=bbr&sni=<name>&allow_insecure=1&pinned_certchain_sha256=<hash>#<name>
//
// allow_insecure=1 comes with pinned_certchain_sha256 for a self-signed certificate: the hash checks
// the server, so the outbound is only insecure when the link has no hash. underlay=1 (a Hiddify
// addition) sends UDP as encrypted datagrams beside the QUIC connection.
func JuicitySingbox(juicityURL string) (*T.Outbound, error) {
	u, err := ParseUrl(juicityURL, 443)
	if err != nil {
		return nil, err
	}
	decoded := u.Params
	pinned := strings.TrimSpace(getOneOfN(decoded, "", "pinned_certchain_sha256", "pinnedcertchainsha256"))
	insecure := getOneOfN(decoded, "", "allow_insecure", "insecure")
	serverName := getOneOfN(decoded, "", "sni", "peer")
	tlsOptions := &T.OutboundTLSOptions{
		Enabled:    true,
		ServerName: serverName,
		Insecure:   pinned == "" && (insecure == "1" || strings.EqualFold(insecure, "true")),
		DisableSNI: getOneOfN(decoded, "", "nosni") != "",
	}
	if valECH := strings.TrimSpace(decoded["ech"]); valECH != "" && toBool(valECH, true) {
		tlsOptions.ECH = getECHOptions(valECH)
	}
	if alpn := decoded["alpn"]; alpn != "" {
		tlsOptions.ALPN = strings.Split(alpn, ",")
	}
	underlay := getOneOfN(decoded, "", "underlay")
	return &T.Outbound{
		Type: C.TypeJuicity,
		Tag:  u.Name,
		Options: &T.JuicityOutboundOptions{
			ServerOptions:               u.GetServerOption(),
			UUID:                        u.Username,
			Password:                    u.Password,
			CongestionControl:           strings.ToLower(getOneOfN(decoded, "", "congestion_control")),
			PinnedCertchainSHA256:       pinned,
			Underlay:                    underlay == "1" || strings.EqualFold(underlay, "true"),
			OutboundTLSOptionsContainer: T.OutboundTLSOptionsContainer{TLS: tlsOptions},
		},
	}, nil
}

// writeJuicityLink is the other half of JuicitySingbox.
func writeJuicityLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.JuicityOutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := newShareLink("juicity", out.Tag, options.ServerOptions)
	link.setLogin(options.UUID, options.Password)
	link.set("congestion_control", options.CongestionControl)
	insecure := options.PinnedCertchainSHA256 != ""
	if tls := options.TLS; tls != nil {
		insecure = insecure || tls.Insecure
		link.set("sni", tls.ServerName)
		link.setList("alpn", tls.ALPN)
		link.setBool("nosni", tls.DisableSNI)
		link.set("ech", echLinkValue(tls.ECH))
	}
	link.setBool("allow_insecure", insecure)
	link.set("pinned_certchain_sha256", options.PinnedCertchainSHA256)
	link.setBool("underlay", options.Underlay)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
