package ray2sing

import (
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// ShadowQUICSingbox reads an sq:// link, the share link the ShadowQUIC author endorses
// (spongebob888/shadowquic discussion #160), also written shadowquic://:
// sq://<username>:<password>@<host>:<port>?sni=<jls upstream>&udp_mode=datagram|stream&zero_rtt=true&alpn=h3#<name>
//
// UDP goes over streams unless udp_mode=datagram, as the reference clients read it; zero_rtt
// turns on by its presence. congestion_control (or cc) is a Hiddify addition.
func ShadowQUICSingbox(shadowquicURL string) (*T.Outbound, error) {
	u, err := ParseUrl(shadowquicURL, 443)
	if err != nil {
		return nil, err
	}
	if u.Username == "" || u.Password == "" {
		return nil, E.New("shadowquic: missing username or password")
	}
	decoded := u.Params
	options := &T.ShadowQUICOutboundOptions{
		ServerOptions:     u.GetServerOption(),
		Username:          u.Username,
		Password:          u.Password,
		ServerName:        getOneOfN(decoded, "", "sni", "server_name", "peer"),
		CongestionControl: strings.ToLower(getOneOfN(decoded, "", "congestion_control", "cc")),
		UDPOverStream:     !strings.EqualFold(getOneOfN(decoded, "stream", "udp_mode"), "datagram"),
	}
	if zeroRTT, ok := decoded[normalizeStr("zero_rtt")]; ok {
		options.ZeroRTTHandshake = zeroRTT != "0" && !strings.EqualFold(zeroRTT, "false")
	}
	if alpn := decoded["alpn"]; alpn != "" {
		options.ALPN = strings.Split(alpn, ",")
	}
	return &T.Outbound{
		Type:    C.TypeShadowQUIC,
		Tag:     u.Name,
		Options: options,
	}, nil
}
