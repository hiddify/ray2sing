package ray2sing

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// shareLink is a link that is being written. Its parameters keep the order they are set in. The functions of
// this file are the other half of common.go, kcp.go, xdrive.go and xhttp_extra.go.
type shareLink struct {
	scheme      string // without "://"
	user        string
	password    string
	hasPassword bool
	host        string
	port        uint16 // left out when 0
	path        string
	body        string // what stands between the scheme and the name, in place of all of the above
	params      []linkParam
	name        string
}

type linkParam struct{ key, value string }

func newShareLink(scheme, name string, server T.ServerOptions) *shareLink {
	return &shareLink{scheme: scheme, name: name, host: server.Server, port: server.ServerPort}
}

// set adds a parameter; an empty value adds none.
func (l *shareLink) set(key, value string) {
	if value != "" {
		l.params = append(l.params, linkParam{key, value})
	}
}

// add adds a parameter also when it is empty, or there already.
func (l *shareLink) add(key, value string) {
	l.params = append(l.params, linkParam{key, value})
}

func (l *shareLink) get(key string) string {
	for _, param := range l.params {
		if param.key == key {
			return param.value
		}
	}
	return ""
}

func (l *shareLink) setBool(key string, value bool) {
	if value {
		l.set(key, "1")
	}
}

func (l *shareLink) setInt(key string, value int) {
	if value != 0 {
		l.set(key, strconv.Itoa(value))
	}
}

func (l *shareLink) setList(key string, values []string) {
	l.set(key, strings.Join(values, ","))
}

func (l *shareLink) setDuration(key string, value badoption.Duration) {
	if value != 0 {
		l.set(key, value.Build().String())
	}
}

func (l *shareLink) setPrefixes(key string, prefixes []netip.Prefix) {
	l.setList(key, prefixTexts(prefixes))
}

func prefixTexts(prefixes []netip.Prefix) []string {
	var texts []string
	for _, prefix := range prefixes {
		texts = append(texts, prefix.String())
	}
	return texts
}

func (l *shareLink) setLogin(user, password string) {
	l.user, l.password, l.hasPassword = user, password, password != ""
}

// escapeLink escapes everything but letters, digits and "-._~", and a space as %20, which every app reads.
func escapeLink(text string) string {
	return strings.ReplaceAll(url.QueryEscape(text), "+", "%20")
}

// escapeLinkValue leaves the "," and ":" of a value as they are, for a link that can be read.
func escapeLinkValue(text string) string {
	return strings.NewReplacer("%2C", ",", "%3A", ":").Replace(escapeLink(text))
}

func (l *shareLink) String() string {
	var out strings.Builder
	out.WriteString(l.scheme + "://")
	if l.body != "" {
		out.WriteString(l.body)
	} else {
		if l.user != "" || l.hasPassword {
			out.WriteString(escapeLink(l.user))
			if l.hasPassword {
				out.WriteString(":" + escapeLink(l.password))
			}
			out.WriteString("@")
		}
		if l.port != 0 {
			out.WriteString(net.JoinHostPort(strings.Trim(l.host, "[]"), strconv.Itoa(int(l.port))))
		} else if strings.Contains(l.host, ":") {
			out.WriteString("[" + strings.Trim(l.host, "[]") + "]")
		} else {
			out.WriteString(l.host)
		}
		out.WriteString(l.path)
	}
	for i, param := range l.params {
		if i == 0 {
			out.WriteString("?")
		} else {
			out.WriteString("&")
		}
		out.WriteString(param.key + "=" + escapeLinkValue(param.value))
	}
	if l.name != "" {
		out.WriteString("#" + escapeLink(l.name))
	}
	return out.String()
}

// setDialer is the other half of getDialerOptions, without the finalmask.
func (l *shareLink) setDialer(dialer T.DialerOptions) {
	if fragment := dialer.TLSFragment; fragment.Enabled && fragment.Size != "" {
		l.set("fragment", "tlshello,"+fragment.Size+","+fragment.Sleep)
	}
	l.setBool("tfo", dialer.TCPFastOpen)
}

// setFinalMask is the other half of applyFinalMask. quicParams are those of a Hysteria2 link.
func (l *shareLink) setFinalMask(mask *T.FinalMaskOptions, quicParams map[string]any) {
	content := map[string]any{}
	if mask != nil {
		if len(mask.TCP) > 0 {
			content["tcp"] = mask.TCP
		}
		if len(mask.UDP) > 0 {
			content["udp"] = mask.UDP
		}
	}
	if len(quicParams) > 0 {
		content["quicParams"] = quicParams
	}
	if len(content) > 0 {
		l.set("fm", jsonLine(content))
	}
}

func jsonLine(value any) string {
	content, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return string(content)
}

// setMultiplex is the other half of getMuxOptions.
func (l *shareLink) setMultiplex(mux *T.OutboundMultiplexOptions) {
	if mux == nil || !mux.Enabled {
		return
	}
	protocol := mux.Protocol
	if protocol == "" {
		protocol = defaultMuxProtocol
	}
	l.set("muxtype", protocol)
	l.setInt("muxmaxc", mux.MaxConnections)
	l.setInt("muxsmax", mux.MaxStreams)
	l.setInt("mux", mux.MinStreams)
	l.setBool("muxpad", mux.Padding)
	if mux.Brutal != nil && mux.Brutal.Enabled {
		l.add("muxup", strconv.Itoa(mux.Brutal.UpMbps))
		l.add("muxdown", strconv.Itoa(mux.Brutal.DownMbps))
	}
}

// defaultMuxProtocol is what sing-box uses for a multiplex that names none.
const defaultMuxProtocol = "h2mux"

// setTLS is the other half of getTLSOptions and getRealityOptions. server is the address of the proxy: it is
// written as the sni where a link without one would take its name from somewhere else.
func (l *shareLink) setTLS(tls *T.OutboundTLSOptions, server string) {
	if tls == nil || !tls.Enabled {
		return
	}
	isReality := tls.Reality != nil && tls.Reality.Enabled
	if isReality {
		l.set("security", "reality")
	} else {
		l.set("security", "tls")
	}
	if tls.ServerName != "" {
		l.set("sni", tls.ServerName)
	} else if !tls.DisableSNI {
		l.set("sni", server)
	}
	if tls.UTLS != nil && tls.UTLS.Enabled {
		fingerprint := tls.UTLS.Fingerprint
		if fingerprint == "" {
			fingerprint = "chrome" // as the core
		}
		l.set("fp", fingerprint)
	}
	l.setList("alpn", tls.ALPN)
	if isReality {
		l.set("pbk", tls.Reality.PublicKey)
		l.set("sid", tls.Reality.ShortID)
		l.set("keyshare", tls.Reality.KeyShare)
		l.set("pqv", tls.Reality.Mldsa65Verify)
	}
	l.setTLSChecks(tls)
	l.setBool("nosni", tls.DisableSNI)
	l.set("ech", echLinkValue(tls.ECH))
	l.set("cipherSuites", strings.Join(tls.CipherSuites, ":"))
	l.set("spoof", tls.Spoof)
	if tls.Spoof != "" {
		l.set("spoof_method", tls.SpoofMethod)
	}
}

// setTLSChecks writes how the server's certificate is checked.
func (l *shareLink) setTLSChecks(tls *T.OutboundTLSOptions) {
	l.setInsecure(tls.Insecure)
	l.setList("pcs", hashTexts(tls.CertificateSHA256))
}

// setInsecure writes insecure by both of its names: each app reads one of them.
func (l *shareLink) setInsecure(insecure bool) {
	l.setBool("insecure", insecure)
	l.setBool("allowInsecure", insecure)
}

func hashTexts(hashes [][]byte) []string {
	var texts []string
	for _, hash := range hashes {
		texts = append(texts, hex.EncodeToString(hash))
	}
	return texts
}

// echLinkValue is the other half of getECHOptions: the ECHConfigList in base64, or "name+server" for one that
// is fetched for another name (the server is not used, but the form has one), or 1.
func echLinkValue(ech *T.OutboundECHOptions) string {
	if ech == nil || !ech.Enabled {
		return ""
	}
	if len(ech.Config) > 0 {
		return echConfigText(ech.Config)
	}
	if ech.QueryServerName != "" {
		return ech.QueryServerName + "+https://1.1.1.1/dns-query"
	}
	return "1"
}

// echConfigText is the base64 inside a PEM of ECH configs.
func echConfigText(config []string) string {
	text := strings.Join(config, "\n")
	text = strings.ReplaceAll(text, "-----BEGIN ECH CONFIGS-----", "")
	text = strings.ReplaceAll(text, "-----END ECH CONFIGS-----", "")
	return strings.Join(strings.Fields(text), "")
}

// setECH is the other half of linkECHOptions.
func (l *shareLink) setECH(ech *T.OutboundECHOptions) {
	if ech == nil || !ech.Enabled {
		return
	}
	if len(ech.Config) > 0 {
		l.set("ech", echConfigText(ech.Config))
	} else {
		l.set("ech", "1")
	}
	l.set("ech_query_server_name", ech.QueryServerName)
}

// setTransport is the other half of getTransportOptions. mask is the finalmask of the dialer: an mKCP link
// has its own as headerType and seed. It returns the finalmask that is left to write.
func (l *shareLink) setTransport(transport *T.V2RayTransportOptions, mask *T.FinalMaskOptions) (*T.FinalMaskOptions, error) {
	if transport == nil || transport.Type == "" || transport.Type == C.V2RayTransportTypeRaw {
		l.set("type", "tcp")
		return mask, nil
	}
	switch transport.Type {
	case C.V2RayTransportTypeHTTP:
		options := transport.HTTPOptions
		if options.Version == 1 {
			l.set("type", "tcp")
			l.set("headerType", "http")
		} else {
			l.set("type", "http")
		}
		l.setList("host", options.Host)
		l.set("path", options.Path)
	case C.V2RayTransportTypeWebsocket:
		options := transport.WebsocketOptions
		l.set("type", "ws")
		l.set("host", headerValue(options.Headers, "Host"))
		path := options.Path
		if options.MaxEarlyData > 0 {
			if path == "" {
				path = "/"
			}
			separator := "?"
			if strings.Contains(path, "?") {
				separator = "&"
			}
			path += separator + "ed=" + strconv.Itoa(int(options.MaxEarlyData))
		}
		l.set("path", path)
	case C.V2RayTransportTypeHTTPUpgrade:
		options := transport.HTTPUpgradeOptions
		l.set("type", "httpupgrade")
		host := options.Host
		if host == "" {
			host = headerValue(options.Headers, "Host")
		}
		l.set("host", host)
		l.set("path", options.Path)
	case C.V2RayTransportTypeGRPC:
		l.set("type", "grpc")
		l.set("serviceName", transport.GRPCOptions.ServiceName)
		l.set("mode", "gun")
	case C.V2RayTransportTypeQUIC:
		l.set("type", "quic")
	case C.V2RayTransportTypeKCP, C.V2RayTransportTypeKCPAlias:
		l.set("type", "kcp")
		l.setInt("mtu", int(transport.KCPOptions.MTU))
		l.setInt("tti", int(transport.KCPOptions.TTI))
		if header, domain, seed, ok := kcpLinkMask(mask); ok {
			l.set("headerType", header)
			l.set("host", domain)
			l.set("seed", seed)
			return nil, nil
		}
	case C.V2RayTransportTypeXDrive:
		l.set("type", "xdrive")
		l.set("xdrive", jsonLine(xdriveLinkValue(transport.XDriveOptions)))
	case C.V2RayTransportTypeXHTTP:
		options := transport.XHTTPOptions
		l.set("type", "xhttp")
		l.set("mode", options.Mode)
		l.set("host", options.Host)
		l.set("path", options.Path)
		l.set("extra", xhttpExtraValue(options))
	default:
		return nil, fmt.Errorf("a link has no form for the transport %s", transport.Type)
	}
	return mask, nil
}

func headerValue(headers badoption.HTTPHeader, name string) string {
	for key, values := range headers {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}

// base64Link is text in the base64 that links have: without padding, and with no "/" that would end the host.
func base64Link(text string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(text))
}

// optionsOf is the options of an outbound or an endpoint, as its own type.
func optionsOf[O any](options any) (*O, error) {
	typed, ok := options.(*O)
	if !ok || typed == nil {
		return nil, fmt.Errorf("unexpected options %T", options)
	}
	return typed, nil
}

// setStream writes what the links of vless, vmess and trojan have in common.
func (l *shareLink) setStream(dialer T.DialerOptions, transport *T.V2RayTransportOptions, tls *T.OutboundTLSOptions, mux *T.OutboundMultiplexOptions, server string) error {
	mask, err := l.setTransport(transport, dialer.FinalMask)
	if err != nil {
		return err
	}
	l.setTLS(tls, server)
	l.setMultiplex(mux)
	l.setDialer(dialer)
	l.setFinalMask(mask, nil)
	return nil
}

// portList is the other half of parsePortRanges.
func portList(ranges []string) string {
	var parts []string
	for _, item := range ranges {
		low, high, isRange := strings.Cut(item, ":")
		if !isRange || low == high {
			parts = append(parts, low)
		} else {
			parts = append(parts, low+"-"+high)
		}
	}
	return strings.Join(parts, ",")
}

// hopIntervalText is the other half of parseHopInterval.
func hopIntervalText(interval, intervalMax badoption.Duration) string {
	if interval == 0 {
		return ""
	}
	text := strconv.Itoa(int(interval.Build().Seconds()))
	if intervalMax > interval {
		text += "-" + strconv.Itoa(int(intervalMax.Build().Seconds()))
	}
	return text
}
