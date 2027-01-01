package ray2sing

import (
	"strings"

	T "github.com/sagernet/sing-box/option"
)

func Hysteria2Singbox(hysteria2Url string) (*T.Outbound, error) {
	u, err := ParseUrl(hysteria2Url, 443)
	if err != nil {
		return nil, err
	}
	decoded := u.Params
	var ObfsOpts *T.Hysteria2Obfs
	ObfsOpts = nil
	obfs := strings.ToLower(decoded["obfs"])
	if obfs == "" && decoded["webrtc"] == "1" { // a link of Aetheria
		obfs = "webrtc"
	}
	// "obfs=none" (and "plain") means no obfuscation; sing-box rejects them as an obfs type
	if obfs != "" && obfs != "none" && obfs != "plain" {
		ObfsOpts = &T.Hysteria2Obfs{
			Type:     obfs,
			Password: decoded["obfspassword"],
		}
	}

	ECHOpts := linkECHOptions(decoded["ech"], decoded["echqueryservername"])

	SNI := decoded["sni"]
	if SNI == "" {
		SNI = decoded["hostname"]
	}
	// turnRelay, err := u.GetRelayOptions()
	// if err != nil {
	// 	return nil, err
	// }
	pass := u.Username
	if u.Password != "" {
		pass += ":" + u.Password
	}
	opts := &T.Hysteria2OutboundOptions{
		ServerOptions: u.GetServerOption(),
		ServerPorts:   hysteriaServerPorts(u),
		Obfs:          ObfsOpts,
		Password:      pass,
		OutboundTLSOptionsContainer: T.OutboundTLSOptionsContainer{
			TLS: &T.OutboundTLSOptions{
				Enabled:    true,
				Insecure:   linkInsecure(decoded),
				DisableSNI: isIPOnly(SNI),
				ServerName: SNI,
				ECH:        ECHOpts,
				// the pin, Hysteria's pinSHA256 or Xray's pcs, checks the server even when the link is insecure
				CertificateSHA256: parsePinnedCertSHA256(decoded["pinsha256"] + "," + decoded["pcs"]),
			},
		},
		// TurnRelay: turnRelay,
	}
	opts.HopInterval, opts.HopIntervalMax = parseHopInterval(decoded["hopinterval"])
	applyHysteria2FinalMask(hysteria2Url, opts)

	return &T.Outbound{Type: "hysteria2", Tag: u.Name, Options: opts}, nil
}

// writeHysteria2Link is the other half of Hysteria2Singbox.
func writeHysteria2Link(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.Hysteria2OutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := newShareLink("hysteria2", out.Tag, options.ServerOptions)
	link.user = options.Password
	if tls := options.TLS; tls != nil {
		link.set("sni", tls.ServerName)
		link.setInsecure(tls.Insecure)
		link.setList("pinSHA256", hashTexts(tls.CertificateSHA256))
		link.setECH(tls.ECH)
	}
	if options.Obfs != nil {
		link.set("obfs", options.Obfs.Type)
		link.set("obfs-password", options.Obfs.Password)
	}
	link.set("mport", portList(options.ServerPorts))
	link.set("hopInterval", hopIntervalText(options.HopInterval, options.HopIntervalMax))
	link.setPortOfRanges(options.ServerPorts)
	link.setFinalMask(options.FinalMask, hysteria2QuicParams(options))
	return link, nil
}
