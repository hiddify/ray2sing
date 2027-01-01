package ray2sing

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// Proxies as outbounds of an Xray config, in the form of Xray 26: the server stands in "settings" itself, as the
// older "vnext" and "servers" are refused there. The other direction, Xray configs as links, is XrayLinks.

// XrayOutbound is a proxy as an outbound of an Xray config. What Xray has no place for is left out; an error
// means that Xray can not run the proxy at all. Its detour is not set, see XrayConfig.
func XrayOutbound(out *T.Outbound) (map[string]any, error) {
	xray := map[string]any{"tag": out.Tag}
	settings := map[string]any{}
	stream := map[string]any{}
	var dialer T.DialerOptions
	var err error
	server := func(options T.ServerOptions) {
		settings["address"] = options.Server
		settings["port"] = options.ServerPort
	}
	switch options := out.Options.(type) {
	case *T.VLESSOutboundOptions:
		xray["protocol"], dialer = "vless", options.DialerOptions
		server(options.ServerOptions)
		settings["id"] = options.UUID
		settings["encryption"] = options.Encryption
		if options.Encryption == "" {
			settings["encryption"] = "none"
		}
		if options.Flow != "" {
			settings["flow"] = options.Flow
		}
		err = setXrayStream(stream, options.Transport, options.TLS)
	case *T.VMessOutboundOptions:
		xray["protocol"], dialer = "vmess", options.DialerOptions
		server(options.ServerOptions)
		settings["id"] = options.UUID
		settings["security"] = options.Security
		if options.Security == "" {
			settings["security"] = "auto"
		}
		if options.AlterId > 0 {
			return nil, errors.New("Xray has no VMess with an alterId")
		}
		err = setXrayStream(stream, options.Transport, options.TLS)
	case *T.TrojanOutboundOptions:
		xray["protocol"], dialer = "trojan", options.DialerOptions
		server(options.ServerOptions)
		settings["password"] = options.Password
		err = setXrayStream(stream, options.Transport, options.TLS)
	case *T.ShadowsocksOutboundOptions:
		if options.Plugin != "" {
			return nil, errors.New("Xray has no Shadowsocks plugins")
		}
		xray["protocol"], dialer = "shadowsocks", options.DialerOptions
		server(options.ServerOptions)
		settings["method"] = options.Method
		settings["password"] = options.Password
	case *T.SOCKSOutboundOptions:
		if options.Version != "" && options.Version != "5" {
			return nil, errors.New("Xray's SOCKS outbound is of version 5 only")
		}
		xray["protocol"], dialer = "socks", options.DialerOptions
		server(options.ServerOptions)
		setXrayLogin(settings, options.Username, options.Password)
	case *T.HTTPOutboundOptions:
		if options.Path != "" {
			return nil, errors.New("Xray's HTTP outbound has no path")
		}
		xray["protocol"], dialer = "http", options.DialerOptions
		server(options.ServerOptions)
		setXrayLogin(settings, options.Username, options.Password)
		if len(options.Headers) > 0 {
			headers := map[string]string{}
			for name := range options.Headers {
				headers[name] = headerValue(options.Headers, name)
			}
			settings["headers"] = headers
		}
		setXrayTLS(stream, options.TLS)
	case *T.Hysteria2OutboundOptions:
		xray["protocol"], dialer = "hysteria", options.DialerOptions
		server(options.ServerOptions)
		settings["version"] = 2
		stream["network"] = "hysteria"
		stream["hysteriaSettings"] = map[string]any{"version": 2, "auth": options.Password}
		setXrayTLS(stream, options.TLS)
		if tls, ok := stream["tlsSettings"].(map[string]any); ok && tls["alpn"] == nil {
			tls["alpn"] = []string{"h3"}
		}
		dialer.FinalMask, err = hysteria2XrayMask(options)
	case *T.DirectOutboundOptions:
		xray["protocol"], dialer = "freedom", options.DialerOptions
	default:
		return nil, fmt.Errorf("Xray has no outbound of the type %s", out.Type)
	}
	if err != nil {
		return nil, err
	}
	if err := finishXrayStream(stream, dialer); err != nil {
		return nil, err
	}
	if len(settings) > 0 {
		xray["settings"] = settings
	}
	if len(stream) > 0 {
		xray["streamSettings"] = stream
	}
	return xray, nil
}

// XrayEndpoint is XrayOutbound for an endpoint, of which Xray has WireGuard.
func XrayEndpoint(end *T.Endpoint) (map[string]any, error) {
	options, ok := end.Options.(*T.WireGuardEndpointOptions)
	if !ok {
		return nil, fmt.Errorf("Xray has no outbound of the type %s", end.Type)
	}
	settings := map[string]any{"secretKey": options.PrivateKey, "address": prefixTexts(options.Address)}
	mtu := options.MTU
	if mtu == 0 {
		mtu = defaultWireGuardMTU
	}
	settings["mtu"] = mtu
	var peers []any
	for _, peer := range options.Peers {
		item := map[string]any{"publicKey": peer.PublicKey, "endpoint": net.JoinHostPort(strings.Trim(peer.Address, "[]"), strconv.Itoa(int(peer.Port)))}
		if peer.PreSharedKey != "" {
			item["preSharedKey"] = peer.PreSharedKey
		}
		if peer.PersistentKeepaliveInterval != 0 {
			item["keepAlive"] = peer.PersistentKeepaliveInterval
		}
		if len(peer.AllowedIPs) > 0 {
			item["allowedIPs"] = prefixTexts(peer.AllowedIPs)
		}
		if len(peer.Reserved) > 0 {
			reserved := make([]int, len(peer.Reserved)) // []uint8 would be written in base64
			for i, b := range peer.Reserved {
				reserved[i] = int(b)
			}
			settings["reserved"] = reserved
		}
		peers = append(peers, item)
	}
	settings["peers"] = peers
	xray := map[string]any{"tag": end.Tag, "protocol": "wireguard", "settings": settings}
	stream := map[string]any{}
	if err := finishXrayStream(stream, options.DialerOptions); err != nil {
		return nil, err
	}
	if len(stream) > 0 {
		xray["streamSettings"] = stream
	}
	return xray, nil
}

func setXrayLogin(settings map[string]any, user, password string) {
	if user != "" {
		settings["user"] = user
		settings["pass"] = password
	}
}

// setXrayStream writes a transport and the TLS of a proxy.
func setXrayStream(stream map[string]any, transport *T.V2RayTransportOptions, tls *T.OutboundTLSOptions) error {
	network, settings := "raw", map[string]any{}
	if transport != nil {
		set := func(key, value string) {
			if value != "" {
				settings[key] = value
			}
		}
		headers := func(list map[string]string) {
			if len(list) > 0 {
				settings["headers"] = list
			}
		}
		switch transport.Type {
		case "", C.V2RayTransportTypeRaw:
		case C.V2RayTransportTypeHTTP:
			options := transport.HTTPOptions
			if options.Version != 1 {
				// Xray's own HTTP/2 transport became XHTTP; its stream-one mode is the same request
				return errors.New("Xray no longer has the HTTP/2 transport")
			}
			request := map[string]any{"path": []string{"/"}}
			if options.Path != "" {
				request["path"] = []string{options.Path}
			}
			if len(options.Host) > 0 {
				request["headers"] = map[string]any{"Host": []string(options.Host)}
			}
			settings["header"] = map[string]any{"type": "http", "request": request}
		case C.V2RayTransportTypeWebsocket:
			network = "ws"
			options := transport.WebsocketOptions
			link := &shareLink{}
			if _, err := link.setTransport(transport, nil); err != nil {
				return err
			}
			set("path", link.get("path")) // with its early data
			set("host", link.get("host"))
			headers(otherHeaders(options.Headers))
		case C.V2RayTransportTypeHTTPUpgrade:
			network = "httpupgrade"
			options := transport.HTTPUpgradeOptions
			set("path", options.Path)
			if set("host", options.Host); options.Host == "" {
				set("host", headerValue(options.Headers, "Host"))
			}
			headers(otherHeaders(options.Headers))
		case C.V2RayTransportTypeGRPC:
			network = "grpc"
			options := transport.GRPCOptions
			set("serviceName", options.ServiceName)
			if seconds := int(options.IdleTimeout.Build().Seconds()); seconds > 0 {
				settings["idle_timeout"] = seconds
			}
			if seconds := int(options.PingTimeout.Build().Seconds()); seconds > 0 {
				settings["health_check_timeout"] = seconds
			}
			if options.PermitWithoutStream {
				settings["permit_without_stream"] = true
			}
		case C.V2RayTransportTypeKCP, C.V2RayTransportTypeKCPAlias: // its header and seed are in the finalmask
			network = "kcp"
			if options := transport.KCPOptions; options.MTU != 0 {
				settings["mtu"] = options.MTU
			}
			if options := transport.KCPOptions; options.TTI != 0 {
				settings["tti"] = options.TTI
			}
		case C.V2RayTransportTypeXHTTP:
			network = "xhttp"
			options := transport.XHTTPOptions
			set("mode", options.Mode)
			set("host", options.Host)
			set("path", options.Path)
			if extra := xhttpExtraValue(options); extra != "" {
				settings["extra"] = json.RawMessage(extra)
			}
		case C.V2RayTransportTypeXDrive:
			network = "xdrive"
			settings = xdriveLinkValue(transport.XDriveOptions)
			for _, key := range []string{"address", "port"} {
				if value, ok := settings[key]; ok {
					stream[key] = value
					delete(settings, key)
				}
			}
		default:
			return fmt.Errorf("Xray has no transport %s", transport.Type)
		}
	}
	stream["network"] = network
	if len(settings) > 0 {
		stream[network+"Settings"] = settings
	}
	setXrayTLS(stream, tls)
	return nil
}

// otherHeaders are the headers but for Host, which Xray has as "host".
func otherHeaders(headers badoption.HTTPHeader) map[string]string {
	others := map[string]string{}
	for name, values := range headers {
		if !strings.EqualFold(name, "Host") && len(values) > 0 {
			others[name] = values[0]
		}
	}
	return others
}

// setXrayTLS writes tls as the security of an Xray stream.
func setXrayTLS(stream map[string]any, tls *T.OutboundTLSOptions) {
	if tls == nil || !tls.Enabled {
		return
	}
	settings := map[string]any{}
	if tls.ServerName != "" {
		settings["serverName"] = tls.ServerName
	}
	if tls.UTLS != nil && tls.UTLS.Enabled {
		settings["fingerprint"] = tls.UTLS.Fingerprint
		if tls.UTLS.Fingerprint == "" {
			settings["fingerprint"] = "chrome"
		}
	}
	if reality := tls.Reality; reality != nil && reality.Enabled {
		settings["password"] = reality.PublicKey // "publicKey" before Xray 25.9, which is still read
		settings["publicKey"] = reality.PublicKey
		settings["shortId"] = reality.ShortID
		if reality.Mldsa65Verify != "" {
			settings["mldsa65Verify"] = reality.Mldsa65Verify
		}
		stream["security"], stream["realitySettings"] = "reality", settings
		return
	}
	if len(tls.ALPN) > 0 {
		settings["alpn"] = []string(tls.ALPN)
	}
	if len(tls.CertificateSHA256) > 0 {
		settings["pinnedPeerCertSha256"] = strings.Join(hashTexts(tls.CertificateSHA256), ",")
	} else if tls.Insecure {
		settings["allowInsecure"] = true // refused since Xray 26, which has nothing in its place
	}
	if len(tls.CipherSuites) > 0 {
		settings["cipherSuites"] = strings.Join(tls.CipherSuites, ":")
	}
	if ech := echLinkValue(tls.ECH); ech == "1" {
		settings["echConfigList"] = "https://1.1.1.1/dns-query" // the server that Xray asks for it
	} else if ech != "" {
		settings["echConfigList"] = ech
	}
	stream["security"] = "tls"
	if len(settings) > 0 {
		stream["tlsSettings"] = settings
	}
}

// finishXrayStream writes the finalmask and the options of the socket. The fragment of the ClientHello is a
// finalmask in Xray too.
func finishXrayStream(stream map[string]any, dialer T.DialerOptions) error {
	mask := map[string]any{}
	var tcp []any
	if dialer.FinalMask != nil {
		if name := maskNotOfXray(dialer.FinalMask); name != "" {
			return errors.New("Xray has no finalmask " + name) // it would refuse the whole config
		}
		for _, item := range dialer.FinalMask.TCP {
			tcp = append(tcp, item)
		}
		if len(dialer.FinalMask.UDP) > 0 {
			mask["udp"] = dialer.FinalMask.UDP
		}
		if len(dialer.FinalMask.QuicParams) > 0 {
			mask["quicParams"] = json.RawMessage(dialer.FinalMask.QuicParams)
		}
	}
	if fragment := fragmentMask(dialer.TLSFragment); fragment != nil {
		tcp = append([]any{fragment}, tcp...)
	}
	if len(tcp) > 0 {
		mask["tcp"] = tcp
	}
	if len(mask) > 0 {
		stream["finalmask"] = mask
	}
	if dialer.TCPFastOpen {
		stream["sockopt"] = map[string]any{"tcpFastOpen": true}
	}
	return nil
}

// hysteria2XrayMask is the finalmask of a Hysteria2 outbound in Xray, which has the obfuscation, the port
// hopping and the QUIC settings there.
func hysteria2XrayMask(options *T.Hysteria2OutboundOptions) (*T.FinalMaskOptions, error) {
	mask := T.FinalMaskOptions{}
	if options.FinalMask != nil {
		mask.TCP = options.FinalMask.TCP
		mask.UDP = append(mask.UDP, options.FinalMask.UDP...)
	}
	add := func(kind string, settings map[string]any) {
		mask.UDP = append(mask.UDP, T.FinalMaskItem{Type: kind, Settings: []byte(jsonLine(settings))})
	}
	if options.Obfs != nil {
		settings := map[string]any{"password": options.Obfs.Password}
		switch options.Obfs.Type {
		case C.Hysteria2ObfsTypeSalamander:
		case C.Hysteria2ObfsTypeGecko: // salamander with packets of a random size
			gecko := options.Obfs.GeckoOptions
			low, high := gecko.MinPacketSize, gecko.MaxPacketSize
			if low == 0 {
				low = defaultGeckoMin
			}
			if high == 0 {
				high = defaultGeckoMax
			}
			settings["packetSize"] = fmt.Sprintf("%d-%d", low, high)
		default:
			return nil, fmt.Errorf("Xray has no Hysteria2 obfuscation %s", options.Obfs.Type)
		}
		add("salamander", settings)
	}
	if len(options.ServerPorts) > 0 {
		settings := map[string]any{"mode": "intervalLocal,intervalRemote", "remotePorts": portList(options.ServerPorts)}
		if interval := hopIntervalText(options.HopInterval, options.HopIntervalMax); interval != "" {
			settings["interval"] = interval
		}
		add("udphop", settings)
	}
	if params := hysteria2QuicParams(options); len(params) > 0 {
		mask.QuicParams = []byte(jsonLine(params))
	}
	return &mask, nil
}

// xrayReader reads a link with an "x" before its scheme (xvless://) into the Xray outbound.
func xrayReader(read ParserFunc) ParserFunc {
	return func(link string) (*T.Outbound, error) {
		out, err := read(strings.TrimPrefix(link, "x"))
		if err != nil {
			return nil, err
		}
		xray, err := XrayOutbound(out)
		if err != nil {
			return nil, err
		}
		return &T.Outbound{Type: C.TypeXray, Tag: out.Tag, Options: &T.XrayOutboundOptions{UDPOverTCP: &T.UDPOverTCPOptions{}, XConfig: &xray}}, nil
	}
}

// fragmentMask is the fragment of the ClientHello as a finalmask, or nil without one.
func fragmentMask(fragment T.TLSFragmentOptions) *T.FinalMaskItem {
	if !fragment.Enabled || fragment.Size == "" {
		return nil
	}
	settings := map[string]any{"packets": "tlshello", "length": fragment.Size}
	if fragment.Sleep != "" {
		settings["delay"] = fragment.Sleep
	}
	return &T.FinalMaskItem{Type: "fragment", Settings: []byte(jsonLine(settings))}
}

// defaultGeckoMin and defaultGeckoMax are the packet sizes of Hysteria2's obfuscation gecko when it has none.
const defaultGeckoMin, defaultGeckoMax = 512, 1200

// The finalmasks that Xray 26 has. The others are Hiddify's, or of other forks of Xray.
var (
	xrayTCPMasks = []string{"filter", "header-custom", "proxy-protocol", "fragment", "tsudoku", "xmc"}
	xrayUDPMasks = []string{"filter", "header-custom", "mkcp-legacy", "noise", "salamander", "tsudoku", "xdns", "xicmp", "realm", "udphop", "turn"}
)

// maskNotOfXray is the first mask that Xray does not have, or "".
func maskNotOfXray(mask *T.FinalMaskOptions) string {
	for _, item := range mask.TCP {
		if !slices.Contains(xrayTCPMasks, strings.ToLower(item.Type)) {
			return item.Type
		}
	}
	for _, item := range mask.UDP {
		if !slices.Contains(xrayUDPMasks, strings.ToLower(item.Type)) {
			return item.Type
		}
	}
	return ""
}
