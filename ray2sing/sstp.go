package ray2sing

import (
	"errors"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// SSTPSingbox reads an sstp:// link into an sstp-client endpoint:
//
//	sstp://<user>:<password>@<server>:<port>?sni=<name>&insecure=1&auth=mschapv2,mschap&mppe=1&host=<name>#<name>
//
// The port is 443 when left out. SSTP always runs inside TLS, so the TLS block is always on:
// sni is its server name (the server address when left out) and insecure=1 skips the check of
// the server certificate. auth lists the PPP authentication methods to offer, mppe asks for
// MPPE encryption, host is the name sent in the SSTP HTTP request and identity names the
// client to the server (auth=eap-tls takes its certificates from the app's TLS client options).
func SSTPSingbox(link string) (*T.Endpoint, error) {
	u, err := ParseUrl(link, 443)
	if err != nil {
		return nil, err
	}
	if u.Hostname == "" {
		return nil, errors.New("sstp link: the server is missing")
	}
	decoded := u.Params
	serverName := strings.TrimSpace(decoded["sni"])
	if serverName == "" {
		serverName = u.Hostname
	}
	insecure, _ := getOneOf(decoded, "insecure", "allowinsecure")
	options := &T.SSTPClientEndpointOptions{
		DialerOptions: getDialerOptions(decoded),
		ServerOptions: u.GetServerOption(),
		SSTPEndpointOptions: T.SSTPEndpointOptions{
			MPPE: toBool(decoded["mppe"], false),
		},
		OutboundTLSOptionsContainer: T.OutboundTLSOptionsContainer{TLS: &T.OutboundTLSOptions{
			Enabled:    true,
			ServerName: serverName,
			Insecure:   insecure == "true" || insecure == "1",
		}},
		Host:     decoded["host"],
		Username: u.Username,
		Password: u.Password,
		Identity: decoded["identity"],
	}
	if auth := strings.TrimSpace(getOneOfN(decoded, "", "auth", "auth_methods")); auth != "" {
		options.AuthMethods = badoption.Listable[string](strings.Split(strings.ToLower(auth), ","))
	}
	name := u.Name
	if name == "" {
		name = u.Hostname
	}
	return &T.Endpoint{Type: C.TypeSSTPClient, Tag: name, Options: options}, nil
}

// writeSstpLink is the other half of SSTPSingbox.
func writeSstpLink(out *T.Endpoint) (*shareLink, error) {
	options, err := optionsOf[T.SSTPClientEndpointOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := newShareLink("sstp", out.Tag, options.ServerOptions)
	link.setLogin(options.Username, options.Password)
	if tls := options.TLS; tls != nil {
		link.set("sni", tls.ServerName)
		link.setInsecure(tls.Insecure)
	}
	link.setList("auth", options.AuthMethods)
	link.setBool("mppe", options.MPPE)
	link.set("host", options.Host)
	link.set("identity", options.Identity)
	link.setDialer(options.DialerOptions)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
