package ray2sing

import (
	"encoding/json"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

// A masque:// link with protocol=connect-ip is a MASQUE server with a user name and a password (RFC 9484), not one of
// Cloudflare's kind, whose clients have a key. No app shares such links: hiddify-core writes them for the MASQUE
// outbounds of Xray configs.
//
//	masque://<server>:<port>?protocol=connect-ip&user=&pass=&path=&host=&headers=<JSON>&version=2|3&sni=&alpn=&fp=&pcs=#name
func masqueClientSingbox(u *UrlSchema) (*T.Endpoint, error) {
	if u.Hostname == "" || u.Port == 0 {
		return nil, E.New("masque: no server")
	}
	decoded := map[string]string{"security": "tls"}
	for key, value := range u.Params {
		if key != "host" { // the one of the requests, which is no server name
			decoded[key] = value
		}
	}
	options := &T.MASQUEClientEndpointOptions{
		ServerOptions:               T.ServerOptions{Server: strings.Trim(u.Hostname, "[]"), ServerPort: u.Port},
		Username:                    u.Params["user"],
		Password:                    u.Params["pass"],
		Path:                        u.Params["path"],
		Version:                     toInt(u.Params["version"]),
		OutboundTLSOptionsContainer: getTLSOptions(decoded),
	}
	if options.TLS.ServerName == "" {
		options.TLS.ServerName = options.Server
	}
	var headers map[string]string
	if text := u.Params["headers"]; text != "" {
		if err := json.Unmarshal([]byte(text), &headers); err != nil {
			return nil, E.Cause(err, "masque: headers")
		}
	}
	if host := u.Params["host"]; host != "" {
		if headers == nil {
			headers = map[string]string{}
		}
		headers["Host"] = host
	}
	for name, value := range headers {
		if options.Headers == nil {
			options.Headers = badoption.HTTPHeader{}
		}
		options.Headers[name] = badoption.Listable[string]{value}
	}
	out := &T.Endpoint{Type: C.TypeMASQUEClient, Tag: u.Name, Options: options}
	if out.Tag == "" {
		out.Tag = "MASQUE"
	}
	return out, nil
}

// writeMasqueClientLink is the other half of masqueClientSingbox.
func writeMasqueClientLink(out *T.Endpoint) (*shareLink, error) {
	options, err := optionsOf[T.MASQUEClientEndpointOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := newShareLink("masque", out.Tag, options.ServerOptions)
	link.set("protocol", "connect-ip")
	link.set("user", options.Username)
	link.set("pass", options.Password)
	link.set("path", options.Path)
	headers := map[string]string{}
	for name, values := range options.Headers {
		if len(values) == 0 {
			continue
		}
		if strings.EqualFold(name, "host") {
			link.set("host", values[0])
		} else {
			headers[name] = values[0]
		}
	}
	if len(headers) > 0 {
		link.set("headers", jsonLine(headers))
	}
	link.setInt("version", options.Version)
	link.setTLS(options.TLS, options.Server)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
