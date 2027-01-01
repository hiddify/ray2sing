package ray2sing

import (
	"errors"
	"net"
	"net/url"
	"regexp"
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

	defaultMethod, pass, err := shadowsocksUser(u)
	if err != nil {
		return nil, err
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

// shadowsocksUser gives the method and the password of a SIP002 link, whose user part is
// method:password, as it is or in base64. ParseUrl leaves the base64 of many passwords alone (one
// with "." or "?", or in the URL alphabet), as it can not know that a user part must be one of a
// method; here it must. A user part with no method is an error: it was read as method none, which
// sends the traffic to the server's address unencrypted, and only a link that says none asks for that.
func shadowsocksUser(u *UrlSchema) (method string, password string, err error) {
	if u.Password != "" {
		return u.Username, u.Password, nil
	}
	user := u.Username
	if !strings.Contains(user, ":") && !isShadowsocksNone(user) {
		if decoded, err := decodeBase64FaultTolerant(strings.TrimRight(user, "=")); err == nil {
			user = strings.TrimSpace(decoded)
		}
	}
	method, password, _ = strings.Cut(user, ":")
	if isShadowsocksNone(method) {
		return method, password, nil
	}
	if password == "" || !shadowsocksMethod.MatchString(method) {
		return "", "", errors.New("the user part is not method:password")
	}
	return method, password, nil
}

var shadowsocksMethod = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]*$")

func isShadowsocksNone(method string) bool {
	return strings.EqualFold(method, "none") || strings.EqualFold(method, "plain")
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

// writeShadowsocksLink is the other half of ShadowsocksSingbox: a SIP002 link, whose user part is in base64, but for
// the 2022 ciphers, where it is not.
func writeShadowsocksLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.ShadowsocksOutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := newShareLink("ss", out.Tag, options.ServerOptions)
	if strings.HasPrefix(options.Method, "2022-") {
		link.setLogin(options.Method, options.Password)
	} else {
		link.user = base64Link(options.Method + ":" + options.Password)
	}
	if options.Plugin != "" {
		plugin := options.Plugin
		if options.PluginOptions != "" {
			plugin += ";" + options.PluginOptions
		}
		link.set("plugin", plugin)
	}
	link.setBool("uot", options.UDPOverTCP != nil && options.UDPOverTCP.Enabled)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
