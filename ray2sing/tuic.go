package ray2sing

import (
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"strings"

	"time"
)

func TuicSingbox(tuicUrl string) (*T.Outbound, error) {
	u, err := ParseUrl(tuicUrl, 443)
	if err != nil {
		return nil, err
	}
	decoded := u.Params
	ECHOpts := linkECHOptions(decoded["ech"], decoded["echqueryservername"])
	// turnRelay, err := ParseTurnURL(decoded["relay"])
	// if err != nil {
	// 	return nil, err
	// }
	result := T.Outbound{
		Type: "tuic",
		Tag:  u.Name,
		Options: &T.TUICOutboundOptions{
			ServerOptions:     u.GetServerOption(),
			UUID:              u.Username,
			Password:          u.Password,
			CongestionControl: decoded["congestioncontrol"],
			UDPRelayMode:      decoded["udprelaymode"],
			ZeroRTTHandshake:  false,
			Heartbeat:         badoption.Duration(10 * time.Second),
			OutboundTLSOptionsContainer: T.OutboundTLSOptionsContainer{
				TLS: &T.OutboundTLSOptions{
					Enabled:    true,
					DisableSNI: decoded["sni"] == "",
					ServerName: decoded["sni"],
					Insecure:   linkInsecure(decoded),
					ALPN:       strings.Split(getOneOfN(decoded, "h3,spdy/3.1", "alpn"), ","),
					ECH:        ECHOpts,
				},
			},
			// TurnRelay: turnRelay,
		},
	}

	return &result, nil
}

// writeTuicLink is the other half of TuicSingbox.
func writeTuicLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.TUICOutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := newShareLink("tuic", out.Tag, options.ServerOptions)
	link.setLogin(options.UUID, options.Password)
	link.set("congestion_control", options.CongestionControl)
	link.set("udp_relay_mode", options.UDPRelayMode)
	if tls := options.TLS; tls != nil {
		if tls.ServerName != "" {
			link.set("sni", tls.ServerName)
		} else if !tls.DisableSNI { // a link without sni sends none
			link.set("sni", options.Server)
		}
		link.setList("alpn", tls.ALPN)
		link.setInsecure(tls.Insecure)
		link.setECH(tls.ECH)
	}
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
