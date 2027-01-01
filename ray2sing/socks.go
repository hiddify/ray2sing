package ray2sing

import (
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
)

func SocksSingbox(url string) (*T.Outbound, error) {
	u, err := ParseUrl(url, 0)
	if err != nil {
		return nil, err
	}
	opts := T.SOCKSOutboundOptions{
		ServerOptions: u.GetServerOption(),
		Username:      u.Username,
		Password:      u.Password,
	}
	out := &T.Outbound{
		Type:    C.TypeSOCKS,
		Tag:     u.Name,
		Options: &opts,
	}
	// socks4://, socks4a://, socks5:// and socks5h:// name the version; v= in the link wins.
	// socks5h only means the proxy resolves the names, which sing-box's SOCKS5 always lets it do.
	switch strings.ToLower(u.Scheme) {
	case "socks4":
		opts.Version = "4"
	case "socks4a":
		opts.Version = "4a"
	case "socks5", "socks5h":
		opts.Version = "5"
	}
	if version, err := getOneOf(u.Params, "v", "ver", "version"); err == nil {
		opts.Version = version
	}
	// if net, err := getOneOf(u.Params, "net", "network"); err == nil {
	// 	out.SocksOptions.Network= net
	// }
	return out, nil
}

// writeSocksLink is the other half of SocksSingbox.
func writeSocksLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.SOCKSOutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := newShareLink("socks"+options.Version, out.Tag, options.ServerOptions)
	link.setLogin(options.Username, options.Password)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
