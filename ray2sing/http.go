package ray2sing

import (
	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

func HttpSingbox(url string) (*T.Outbound, error) {
	u, err := ParseUrl(url, 0)
	if err != nil {
		return nil, err
	}
	if u.Port == 0 { // a web page or a subscription link, such as https://example.com/sub.txt
		return nil, E.New("not an HTTP proxy, it has no port: ", url)
	}
	opts := T.HTTPOutboundOptions{
		ServerOptions: u.GetServerOption(),
		Username:      u.Username,
		Password:      u.Password,
	}
	out := &T.Outbound{
		Type:    C.TypeHTTP,
		Tag:     u.Name,
		Options: &opts,
	}
	if _, err := getOneOf(u.Params, "tls", "sni", "insecure"); err == nil {
		opts.OutboundTLSOptionsContainer.TLS = &T.OutboundTLSOptions{
			Enabled: true,
		}
	}
	if sni, err := getOneOf(u.Params, "sni"); err == nil {
		opts.OutboundTLSOptionsContainer.TLS.ServerName = sni
	}
	if opts.TLS != nil {
		opts.TLS.Insecure = linkInsecure(u.Params)
	}
	if path, err := getOneOf(u.Params, "path"); err == nil {
		opts.Path = path
	}
	// if net, err := getOneOf(u.Params, "net", "network"); err == nil {
	// 	out.SocksOptions.Network= net
	// }
	return out, nil
}

func HttpsSingbox(url string) (*T.Outbound, error) {
	u, err := ParseUrl(url, 0)
	if err != nil {
		return nil, err
	}
	if u.Port == 0 { // a web page or a subscription link, such as https://example.com/sub.txt
		return nil, E.New("not an HTTP proxy, it has no port: ", url)
	}
	opts := T.HTTPOutboundOptions{
		ServerOptions: u.GetServerOption(),
		Username:      u.Username,
		Password:      u.Password,
	}
	out := &T.Outbound{
		Type:    C.TypeHTTP,
		Tag:     u.Name,
		Options: &opts,
	}
	opts.OutboundTLSOptionsContainer.TLS = &T.OutboundTLSOptions{
		Enabled: true,
	}
	if sni, err := getOneOf(u.Params, "sni"); err == nil {
		opts.OutboundTLSOptionsContainer.TLS.ServerName = sni
	}
	opts.TLS.Insecure = linkInsecure(u.Params)

	if path, err := getOneOf(u.Params, "path"); err == nil {
		opts.Path = path
	}

	// if net, err := getOneOf(u.Params, "net", "network"); err == nil {
	// 	out.SocksOptions.Network= net
	// }
	return out, nil
}

// writeHttpLink is the other half of HttpSingbox and HttpsSingbox.
func writeHttpLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.HTTPOutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	scheme := "http"
	if options.TLS != nil && options.TLS.Enabled {
		scheme = "https"
	}
	link := newShareLink(scheme, out.Tag, options.ServerOptions)
	link.setLogin(options.Username, options.Password)
	if scheme == "https" {
		link.set("sni", options.TLS.ServerName)
		link.setInsecure(options.TLS.Insecure)
	}
	link.set("path", options.Path)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
