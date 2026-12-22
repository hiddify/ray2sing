package ray2sing

import (
	"net"
	"net/url"
	"strconv"
	"strings"

	T "github.com/sagernet/sing-box/option"
)

func ShadowsocksSingbox(shadowsocksUrl string) (*T.Outbound, error) {
	u, err := parseLegacyShadowsocks(shadowsocksUrl)
	if u == nil && err == nil {
		u, err = ParseUrl(shadowsocksUrl, 443)
	}
	if err != nil {
		return nil, err
	}

	decoded := u.Params

	defaultMethod := u.Username
	pass := u.Password
	if u.Password == "" {
		pass = u.Username
		defaultMethod = "none"
	}

	// SIP002: plugin=<name>;<opts>, e.g. "v2ray-plugin;mode=websocket;path=/p;host=h;tls"
	plugin, pluginOpts, _ := strings.Cut(decoded["plugin"], ";")
	if plugin == "simple-obfs" { // its name in some apps
		plugin = "obfs-local"
	}
	if pluginOpts == "" {
		pluginOpts = decoded["pluginopts"]
	}

	defaultMethod = strings.ToLower(defaultMethod)
	switch defaultMethod {
	case "chacha20-poly1305", "xchacha20-poly1305": // short names of the IETF ciphers
		defaultMethod = strings.Replace(defaultMethod, "chacha20-", "chacha20-ietf-", 1)
	case "plain":
		defaultMethod = "none"
	}

	options := &T.ShadowsocksOutboundOptions{
		ServerOptions: u.GetServerOption(),
		Method:        defaultMethod,
		Password:      pass,
		Plugin:        plugin,
		PluginOptions: pluginOpts,
	}
	if toBool(decoded["uot"], false) {
		options.UDPOverTCP = &T.UDPOverTCPOptions{Enabled: true}
	}

	return &T.Outbound{
		Type:    "shadowsocks",
		Tag:     u.Name,
		Options: options,
	}, nil
}

// parseLegacyShadowsocks reads the pre-SIP002 form ss://BASE64(method:password@host:port)#name,
// which v2rayN and many subscriptions still publish. It returns nil, nil for any other form.
// url.Parse cannot read it: with no "@" outside the base64, the whole base64 text becomes the host.
// The decoded fields are used as they are, because a 2022 password holds ":", "/", "+" and "=".
func parseLegacyShadowsocks(link string) (*UrlSchema, error) {
	const scheme = "ss://"
	if len(link) < len(scheme) || !strings.EqualFold(link[:len(scheme)], scheme) {
		return nil, nil
	}
	rest := link[len(scheme):]
	// Standard base64 contains "/", so only "?" and "#" end the encoded part; a trailing "/"
	// before the query (ss://BASE64/?plugin=...) is not part of it.
	end := strings.IndexAny(rest, "?#")
	if end < 0 {
		end = len(rest)
	}
	encoded := strings.TrimSuffix(rest[:end], "/")
	if unescaped, err := url.PathUnescape(encoded); err == nil {
		encoded = unescaped
	}
	if encoded == "" || strings.Contains(encoded, "@") {
		return nil, nil
	}
	decoded, err := decodeBase64FaultTolerant(encoded)
	if err != nil {
		return nil, nil
	}
	decoded = strings.TrimSpace(decoded)
	at := strings.LastIndex(decoded, "@")
	if at < 0 {
		return nil, nil
	}
	method, password, ok := strings.Cut(decoded[:at], ":")
	if !ok || method == "" {
		return nil, nil
	}
	host, portText, err := net.SplitHostPort(decoded[at+1:])
	if err != nil || host == "" {
		return nil, nil
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, nil
	}

	// The name and the parameters (plugin, uot) are read the usual way, with a placeholder host.
	u, err := ParseUrl(scheme+"legacy.invalid"+rest[end:], 443)
	if err != nil {
		return nil, err
	}
	u.Username = method
	u.Password = password
	u.Hostname = host
	u.Port = uint16(port)
	return u, nil
}
