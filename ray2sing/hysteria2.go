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
	// "obfs=none" (and "plain") means no obfuscation; sing-box rejects them as an obfs type
	if obfs := strings.ToLower(decoded["obfs"]); obfs != "" && obfs != "none" && obfs != "plain" {
		ObfsOpts = &T.Hysteria2Obfs{
			Type:     obfs,
			Password: decoded["obfspassword"],
		}
	}

	valECH, hasECH := decoded["ech"]
	hasECH = hasECH && (valECH != "0")
	var ECHOpts *T.OutboundECHOptions
	ECHOpts = nil
	if hasECH {
		ECHOpts = &T.OutboundECHOptions{
			Enabled: hasECH,
		}
	}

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
				CertificateSHA256: parsePinnedCertSHA256(getOneOfN(decoded, "", "pinSHA256", "pcs")),
			},
		},
		// TurnRelay: turnRelay,
	}
	opts.HopInterval, opts.HopIntervalMax = parseHopInterval(decoded["hopinterval"])
	if err := applyHysteria2FinalMask(hysteria2Url, opts); err != nil {
		return nil, err
	}

	return &T.Outbound{Type: "hysteria2", Tag: u.Name, Options: opts}, nil
}
