package ray2sing

import (
	"strings"

	T "github.com/sagernet/sing-box/option"
)

func HysteriaSingbox(hysteriaURL string) (*T.Outbound, error) {
	u, err := ParseUrl(hysteriaURL, 443)
	if err != nil {
		return nil, err
	}
	SNI := getOneOfN(u.Params, "", "peer", "sni")
	opts := T.HysteriaOutboundOptions{
		ServerOptions: u.GetServerOption(),
		ServerPorts:   hysteriaServerPorts(u),
		OutboundTLSOptionsContainer: T.OutboundTLSOptionsContainer{
			TLS: &T.OutboundTLSOptions{
				Enabled:    true,
				DisableSNI: isIPOnly(SNI),
				ServerName: SNI,
				Insecure:   linkInsecure(u.Params),
			},
		},
	}
	// a Hysteria v1 server with its own ALPN refuses the default one
	if alpn := u.Params["alpn"]; alpn != "" {
		opts.TLS.ALPN = strings.Split(alpn, ",")
	}
	singOut := &T.Outbound{
		Type:    u.Scheme,
		Tag:     u.Name,
		Options: &opts,
	}

	opts.AuthString = u.Params["auth"]

	opts.UpMbps = linkMbps(u.Params["upmbps"], hysteriaDefaultUpMbps)
	opts.DownMbps = linkMbps(u.Params["downmbps"], hysteriaDefaultDownMbps)
	opts.HopInterval, _ = parseHopInterval(u.Params["hopinterval"])

	opts.Obfs = getOneOfN(u.Params, "", "obfsparam", "obfspassword")
	// hiddifypanel puts the obfs password directly in "obfs" ("xplus" is only the obfs mode name)
	if obfs := u.Params["obfs"]; opts.Obfs == "" && obfs != "" && obfs != "xplus" && obfs != "none" && obfs != "plain" {
		opts.Obfs = obfs
	}
	return singOut, nil
}
