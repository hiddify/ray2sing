package ray2sing

//based on https://github.com/XTLS/Xray-core/issues/91
//todo merge with https://github.com/XTLS/libXray/
import (
	stdtls "crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strconv"

	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	T "github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

const USER_AGENT string = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36"

type ParserFunc func(string) (*option.Outbound, error)
type EndpointParserFunc func(string) (*T.Endpoint, error)

// isReality reports VLESS-style security=reality or VMess-style tls=reality.
func isReality(decoded map[string]string) bool {
	return decoded["security"] == "reality" || decoded["tls"] == "reality"
}

func getRealityOptions(decoded map[string]string) *T.OutboundRealityOptions {
	return &T.OutboundRealityOptions{
		Enabled:   true,
		PublicKey: decoded["pbk"],
		ShortID:   decoded["sid"],
		KeyShare:  getRealityKeyShare(decoded),

		Mldsa65Verify: decoded["pqv"],
	}
}

// getRealityKeyShare reads keyshare (Hiddify only): "classical" drops the X25519MLKEM768 key share,
// whose ClientHello does not fit in one TCP segment and is blocked by some DPI; "hybrid" or empty
// keeps it, which Xray servers from v26.9.8 require.
func getRealityKeyShare(decoded map[string]string) string {
	keyShare := getOneOfN(decoded, "", "keyshare")
	if keyShare == "" { // vmess JSON keys are not normalized
		keyShare = decoded["key_share"] + decoded["keyShare"]
	}
	return strings.ToLower(keyShare)
}

// getTLSServerName picks the SNI as v2rayN does: sni, then the first transport host, then the vmess
// JSON address. Empty leaves it to the core, which uses the server address. Without the host step
// a link whose address is a CDN IP and whose domain is only in host sends the IP as SNI and fails.
func getTLSServerName(decoded map[string]string) string {
	if sni := strings.TrimSpace(decoded["sni"]); sni != "" {
		return sni
	}
	if host := strings.TrimSpace(strings.Split(decoded["host"], ",")[0]); host != "" {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		return host
	}
	return decoded["add"]
}

func getTLSOptions(decoded map[string]string) T.OutboundTLSOptionsContainer {
	if !(decoded["tls"] == "tls" || decoded["security"] == "tls" || isReality(decoded)) {
		return T.OutboundTLSOptionsContainer{TLS: nil}
	}

	serverName := getTLSServerName(decoded)

	var ECHOpts *option.OutboundECHOptions
	if valECH, hasECH := decoded["ech"]; hasECH && toBool(strings.TrimSpace(valECH), true) { // ech=0 or false: off
		ECHOpts = getECHOptions(valECH)
	}

	fp := decoded["fp"]
	if fp == "" && isReality(decoded) {
		fp = "chrome"
	}
	insecure, err := getOneOf(decoded, "insecure", "allowinsecure")
	if err != nil {
		insecure = "false"
	}
	tlsOptions := &option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: serverName,
		Insecure:   insecure == "true" || insecure == "1",
		DisableSNI: getOneOfN(decoded, "", "nosni") != "",
		ECH:        ECHOpts,
		// TLSTricks:  getTricksOptions(decoded),
	}
	// pcs: Xray pinnedPeerCertSha256
	tlsOptions.CertificateSHA256 = parsePinnedCertSHA256(decoded["pcs"])
	// cipherSuites: Xray's TLS cipher suites, separated by ":" (Xray) or ","; sing-box applies them
	// to the standard TLS client, that is without a fingerprint or with fp=unsafe
	tlsOptions.CipherSuites = parseCipherSuites(getOneOfN(decoded, "", "cipherSuites", "cipher_suites", "cs"))
	tlsOptions.Spoof, tlsOptions.SpoofMethod = getSpoofOptions(decoded)
	// fragment size/sleep is applied via dialer.TLSFragment in getDialerOptions
	// (not tls.fragment) so ClientHello uses the configured ranges.
	if alpn, ok := decoded["alpn"]; ok && alpn != "" {
		net := getOneOfN(decoded, "net")
		if net == "" {
			net = getOneOfN(decoded, "type")
		}
		if net == "httpupgrade" || net == "ws" || net == "grpc" || net == "h2" {
			tlsOptions.ALPN = []string{"h2", "http/1.1"}
		} else {
			tlsOptions.ALPN = strings.Split(alpn, ",")
		}
	}
	// uTLS breaks QUIC/h3 (xhttp QUIC and similar); never enable fingerprint when ALPN is h3.
	useUTLS := fp != "" && !tlsOptions.DisableSNI && getALPNversion(tlsOptions.ALPN) != 3
	if useUTLS {
		tlsOptions.UTLS = &option.OutboundUTLSOptions{
			Enabled:     true,
			Fingerprint: fp,
		}
	}
	return T.OutboundTLSOptionsContainer{
		TLS: tlsOptions,
	}

}

// getSpoofOptions reads the link's SNI spoof: spoof=<allowed SNI> makes sing-box send a fake
// ClientHello with that name before the real one, and spoof_method chooses how the server is made to
// drop the fake (wrong-sequence, wrong-checksum, wrong-ack, wrong-md5, wrong-timestamp). REALITY
// refuses it, so it is not set there. Whether this device can send it (raw sockets) is decided by
// hiddify-core when it builds the config.
func getSpoofOptions(decoded map[string]string) (string, string) {
	if isReality(decoded) {
		return "", ""
	}
	spoof := strings.TrimSpace(getOneOfN(decoded, "", "spoof", "spoof_sni", "spoofSni"))
	if spoof == "" {
		return "", ""
	}
	return spoof, strings.ToLower(strings.TrimSpace(getOneOfN(decoded, "", "spoof_method", "spoofMethod")))
}

// parseCipherSuites keeps the names sing-box knows (Go's secure suites), as Xray skips a name it does not know:
// sing-box refuses the whole outbound for one unknown name. Xray also takes Go's insecure suites, which sing-box
// does not; they are left out too.
func parseCipherSuites(value string) []string {
	known := map[string]bool{}
	for _, suite := range stdtls.CipherSuites() {
		known[suite.Name] = true
	}
	var suites []string
	for _, name := range strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == ',' }) {
		if name = strings.TrimSpace(name); known[name] {
			suites = append(suites, name)
		}
	}
	return suites
}

// parsePinnedCertSHA256 parses Xray's pinnedPeerCertSha256: comma separated hex SHA256 of the server certificate.
// Hysteria's pinSHA256 is one such hash, whose bytes may be separated by ":" or "-".
func parsePinnedCertSHA256(pins string) badoption.Listable[[]byte] {
	var hashes badoption.Listable[[]byte]
	for _, pin := range strings.Split(pins, ",") {
		if hash, err := hex.DecodeString(strings.NewReplacer(":", "", "-", "").Replace(strings.TrimSpace(pin))); err == nil && len(hash) == 32 {
			hashes = append(hashes, hash)
		}
	}
	return hashes
}

// linkInsecure tells whether a link asks not to check the server's certificate: insecure or allowInsecure (Xray's
// name), as 1 or true.
func linkInsecure(decoded map[string]string) bool {
	return toBool(decoded["insecure"], false) || toBool(decoded["allowinsecure"], false)
}

func getTricksOptions(decoded map[string]string) *option.TLSTricksOptions {
	trick := option.TLSTricksOptions{}
	if decoded["mc"] == "1" {
		trick.MixedCaseSNI = true
	}
	trick.PaddingMode = decoded["padmode"]
	trick.PaddingSNI = decoded["padsni"]
	trick.PaddingSize = decoded["padsize"]

	if !trick.MixedCaseSNI && trick.PaddingMode == "" && trick.PaddingSNI == "" && trick.PaddingSize == "" {
		return nil
	}
	return &trick
}
func getFragmentOptions(decoded map[string]string) option.TLSFragmentOptions {
	trick := option.TLSFragmentOptions{}
	fragment := decoded["fragment"]
	if fragment != "" {
		splt := strings.Split(fragment, ",")
		if len(splt) > 2 {
			if splt[0] == "tlshello" {
				trick.Size = splt[1]
				trick.Sleep = splt[2]
			} else {
				trick.Size = splt[0]
				trick.Sleep = splt[1]
			}
		}
	} else {
		trick.Size = decoded["fgsize"]
		trick.Sleep = decoded["fgsleep"]
	}
	if trick.Size != "" {
		trick.Enabled = true
	} else {
		trick.Enabled = false
	}

	return trick
}

// getMuxOptions reads sing-box's multiplex of a link (muxtype and the other mux keys). A link with core=xray is for
// an Xray server, which has no such multiplex and takes it for a connection to sp.mux.sing-box.arpa: nothing
// passes. Hiddify Manager writes both on its XHTTP links when its mux setting is on; other apps ignore the mux keys.
func getMuxOptions(decoded map[string]string) *option.OutboundMultiplexOptions {
	if strings.EqualFold(decoded["core"], "xray") {
		return nil
	}
	mux := option.OutboundMultiplexOptions{}
	mux.Protocol = decoded["muxtype"]
	if mux.Protocol == "" {
		return nil
	}
	mux.Enabled = true
	mux.MaxConnections = toInt(decoded["muxmaxc"])
	// mux.MinStreams = toInt(decoded["muxsmin"])
	mux.MaxStreams = toInt(decoded["muxsmax"])
	mux.MinStreams = toInt(decoded["mux"])
	mux.Padding = toBool(decoded["muxpad"], false) // Hiddify Manager writes True

	if decoded["muxup"] != "" && decoded["muxdown"] != "" {
		mux.Brutal = &option.BrutalOptions{
			Enabled:  true,
			UpMbps:   toInt(decoded["muxup"]),
			DownMbps: toInt(decoded["muxdown"]),
		}
	}
	return &mux
}
func getTransportOptions(decoded map[string]string) (*option.V2RayTransportOptions, error) {
	var transportOptions option.V2RayTransportOptions
	host, net, path := decoded["host"], linkNetwork(decoded), decoded["path"]
	if path == "" {
		path = decoded["servicename"]
	}
	// fmoption.Printf("\n\nheaderType:%s, net:%s, type:%s\n\n", decoded["headerType"], net, decoded["type"])
	// Xray raw TCP with the HTTP header (vless headerType=http, vmess net=tcp type=http) is
	// HTTP/1.1 also over TLS, unlike Xray's "http" network (HTTP/2)
	rawHTTP := false
	if (decoded["type"] == "http" || decoded["headertype"] == "http") && net == "tcp" {
		net = "http"
		rawHTTP = true
	}

	switch net {
	case "tcp":
		return nil, nil
	case "http":
		transportOptions.Type = C.V2RayTransportTypeHTTP
		if decoded["security"] != "tls" || rawHTTP {
			transportOptions.HTTPOptions.Method = "GET"
		}
		if rawHTTP {
			transportOptions.HTTPOptions.Version = 1
			// The browser headers Xray sends for its HTTP header obfuscation. Besides the fingerprint, a request
			// longer than Xray's first read behind a PROXY protocol hop (256 bytes) keeps that read free of the
			// payload: Xray's Trojan inbound parses its header from that first read only and rejects a short one.
			transportOptions.HTTPOptions.Headers = badoption.HTTPHeader{
				"Sec-CH-UA":          {`"Chromium";v="144", "Not:A-Brand";v="24", "Google Chrome";v="144"`},
				"Sec-CH-UA-Mobile":   {"?0"},
				"Sec-CH-UA-Platform": {`"Windows"`},
				"Sec-Fetch-Mode":     {"no-cors"},
				"Sec-Fetch-Dest":     {"empty"},
				"Sec-Fetch-Site":     {"none"},
				"Sec-Fetch-User":     {"?1"},
				"Accept-Encoding":    {"gzip, deflate"},
				"Connection":         {"keep-alive"},
				"Pragma":             {"no-cache"},
			}
		}
		if host != "" {
			transportOptions.HTTPOptions.Host = badoption.Listable[string]{host}
		}
		httpPath := path
		if httpPath == "" {
			httpPath = "/"
		}
		transportOptions.HTTPOptions.Path = httpPath
	case "httpupgrade":
		decoded["alpn"] = "http/1.1"
		transportOptions.Type = C.V2RayTransportTypeHTTPUpgrade
		// The request's Host: a "Host" entry in headers is not sent (Go takes the request's Host field), so a
		// link to a CDN IP over plain HTTP reached the CDN with the IP as Host.
		transportOptions.HTTPUpgradeOptions.Host = host
		if path != "" {
			if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			pathURL, err := url.Parse(escapeBadPercent(path))
			if err != nil {
				return &option.V2RayTransportOptions{}, err
			}
			// pathQuery := pathURL.Query()
			// transportOptions.HTTPUpgradeOptions.MaxEarlyData = 0
			// transportOptions.HTTPUpgradeOptions.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
			// maxEarlyDataString := pathQuery.Get("ed")
			// if maxEarlyDataString != "" {
			// 	maxEarlyDate, err := strconv.ParseUint(maxEarlyDataString, 10, 32)
			// 	if err == nil {
			// 		// transportOptions.HTTPUpgradeOptions.MaxEarlyData = uint32(maxEarlyDate)
			// 		pathQuery.Del("ed")
			// 		pathURL.RawQuery = pathQuery.Encode()
			// 	}
			// }
			transportOptions.HTTPUpgradeOptions.Path = pathURL.String()
		}
	case "ws":
		decoded["alpn"] = "http/1.1"

		transportOptions.Type = C.V2RayTransportTypeWebsocket
		if host != "" {
			transportOptions.WebsocketOptions.Headers = badoption.HTTPHeader{"Host": {host}}
		}
		if path != "" {
			if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			pathURL, err := url.Parse(escapeBadPercent(path))
			if err != nil {
				return &option.V2RayTransportOptions{}, err
			}
			pathQuery := pathURL.Query()
			transportOptions.WebsocketOptions.MaxEarlyData = 0
			transportOptions.WebsocketOptions.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
			maxEarlyDataString := pathQuery.Get("ed")
			if maxEarlyDataString != "" {
				maxEarlyDate, err := strconv.ParseUint(maxEarlyDataString, 10, 32)
				if err == nil {
					transportOptions.WebsocketOptions.MaxEarlyData = uint32(maxEarlyDate)
					pathQuery.Del("ed")
					pathURL.RawQuery = pathQuery.Encode()
				}
			}
			transportOptions.WebsocketOptions.Path = pathURL.String()
		}
	case "grpc":
		decoded["alpn"] = "h2"
		transportOptions.Type = C.V2RayTransportTypeGRPC
		transportOptions.GRPCOptions = option.V2RayGRPCOptions{
			ServiceName:         path,
			IdleTimeout:         badoption.Duration(15 * time.Second),
			PingTimeout:         badoption.Duration(15 * time.Second),
			PermitWithoutStream: false,
		}
	case "quic":
		decoded["alpn"] = "h3"
		transportOptions.Type = C.V2RayTransportTypeQUIC

	case "kcp":
		return getKCPTransport(decoded), nil
	case "xdrive":
		return getXDriveTransport(decoded)
	case "xhttp":
		transportOptions.Type = C.V2RayTransportTypeXHTTP
		transportOptions.XHTTPOptions = option.V2RayXHTTPOptions{
			Mode: getOneOfN(decoded, "auto", "mode"),
			V2RayXHTTPBaseOptions: option.V2RayXHTTPBaseOptions{
				Host: host,
				Path: path,
			},
		}

		if extra := strings.TrimSpace(decoded["extra"]); extra != "" {
			x := parseXHTTPExtra(extra)
			transportOptions.XHTTPOptions.V2RayXHTTPBaseOptions = x.V2RayXHTTPBaseOptions
			if transportOptions.XHTTPOptions.Host == "" {
				transportOptions.XHTTPOptions.Host = host
			}
			if transportOptions.XHTTPOptions.Path == "" {
				transportOptions.XHTTPOptions.Path = path
			}
			if dl := x.DownloadSettings; dl != nil {
				if dl.XHTTPSettings != nil {
					if dl.XHTTPSettings.Path != "" {
						dl.Path = dl.XHTTPSettings.Path
					}
					if dl.XHTTPSettings.Host != "" {
						dl.Host = dl.XHTTPSettings.Host
					}
					if len(dl.XHTTPSettings.Headers) > 0 {
						dl.Headers = dl.XHTTPSettings.Headers
					}
					if dl.XHTTPSettings.H2Params != nil {
						dl.H2Params = dl.XHTTPSettings.H2Params
					}
				}
				transportOptions.XHTTPOptions.Download = &option.V2RayXHTTPDownloadOptions{
					V2RayXHTTPBaseOptions: dl.V2RayXHTTPBaseOptions,
					ServerOptions: option.ServerOptions{
						Server:     dl.Address,
						ServerPort: uint16(dl.Port),
					},
				}
				if transportOptions.XHTTPOptions.Download.Path == "" {
					transportOptions.XHTTPOptions.Download.Path = path
				}
				if dl.Security == "tls" {
					// without tlsSettings Xray uses TLS with its defaults, not plain HTTP
					if dl.TLSSettings == nil {
						dl.TLSSettings = &TLSConfig{}
					}
					transportOptions.XHTTPOptions.Download.TLS = &option.OutboundTLSOptions{
						Enabled:    true,
						ALPN:       dl.TLSSettings.ALPN,
						Insecure:   dl.TLSSettings.Insecure,
						ServerName: dl.TLSSettings.ServerName,
					}
					transportOptions.XHTTPOptions.Download.TLS.CertificateSHA256 = parsePinnedCertSHA256(dl.TLSSettings.PinnedPeerCertSha256)

					if dl.TLSSettings.Fingerprint != "" && getALPNversion(dl.TLSSettings.ALPN) != 3 {
						transportOptions.XHTTPOptions.Download.TLS.UTLS = &option.OutboundUTLSOptions{
							Enabled:     true,
							Fingerprint: dl.TLSSettings.Fingerprint,
						}
					}
				}
				if dl.Security == "reality" && dl.REALITYSettings != nil {
					transportOptions.XHTTPOptions.Download.TLS = &option.OutboundTLSOptions{
						Enabled: true,
						Reality: &option.OutboundRealityOptions{
							Enabled:   true,
							PublicKey: dl.REALITYSettings.publicKey(),
							ShortID:   dl.REALITYSettings.ShortId,
							KeyShare:  strings.ToLower(dl.REALITYSettings.KeyShare),

							Mldsa65Verify: dl.REALITYSettings.Mldsa65Verify,
						},
						ServerName: dl.REALITYSettings.ServerName,
					}
					if dl.REALITYSettings.KeyShare == "" {
						transportOptions.XHTTPOptions.Download.TLS.Reality.KeyShare = getRealityKeyShare(decoded)
					}
					if dl.REALITYSettings.Fingerprint != "" {
						transportOptions.XHTTPOptions.Download.TLS.UTLS = &option.OutboundUTLSOptions{
							Enabled:     true,
							Fingerprint: dl.REALITYSettings.Fingerprint,
						}
					}
				}

			}

		}

		// 	var extraConfig option.V2RayXHTTPBaseOptions
		// 	err := json.Unmarshal([]byte(extra), &extraConfig)
		// 	if err != nil {
		// 		return nil, err
		// 	}
		// 	if headers, ok := extraConfig["headers"]; ok {
		// 		if headersMap, ok := headers.(map[string]string); ok {
		// 			transportOptions.XHTTPOptions.Headers = make(badoption.HTTPHeader, len(headersMap))
		// 			for k, v := range headersMap {
		// 				transportOptions.XHTTPOptions.Headers[k] = badoption.Listable[string]{v}
		// 			}
		// 		}
		// 	}
		// 	if dlsettings, ok := extraConfig["downloadSettings"]; ok {
		// 		if dlsettingsMap, ok := dlsettings.(map[string]any); ok {
		// 			if addr, ok := dlsettingsMap["address"]; ok {
		// 				if addrs, ok := addr.(string); ok {
		// 					transportOptions.XHTTPOptions.DownloadServer = addrs
		// 				}
		// 			}
		// 			if port, ok := dlsettingsMap["port"]; ok {
		// 				if portInt, ok := port.(int); ok {
		// 					transportOptions.XHTTPOptions.DownloadServerPort = uint16(portInt)
		// 				} else if portuInt, ok := port.(uint16); ok {
		// 					transportOptions.XHTTPOptions.DownloadServerPort = portuInt
		// 				} else if ports, ok := port.(string); ok {
		// 					transportOptions.XHTTPOptions.DownloadServerPort = toUInt16(ports, 0)
		// 				}
		// 			}

		// 		}
		// 	}
		// 	if noGRPCHeader, ok := extraConfig["noGRPCHeader"]; ok {
		// 		if noGRPCHeaderb, ok := noGRPCHeader.(bool); ok {
		// 			transportOptions.XHTTPOptions.NoGRPCHeader = noGRPCHeaderb
		// 		}
		// 	}
		// 	if noSSEHeader, ok := extraConfig["noSSEHeader"]; ok {
		// 		if noSSEHeaderb, ok := noSSEHeader.(bool); ok {
		// 			transportOptions.XHTTPOptions.NoGRPCHeader = noSSEHeaderb
		// 		}
		// 	}

		// 	if scMaxBufferedPosts, ok := extraConfig["scMaxBufferedPosts"]; ok {
		// 		if scMaxBufferedPosti, ok := scMaxBufferedPosts.(int); ok {
		// 			transportOptions.XHTTPOptions.MaxEachPostBytes = uint64(scMaxBufferedPosti)
		// 		}
		// 	}

		// res["extra"] = extraConfig
		// }

	default:
		return nil, E.New("unknown transport type: " + net)
	}

	return &transportOptions, nil
}
func getALPNversion(s []string) int {
	if len(s) == 0 {
		return 1
	}
	if s[0] == "h3" {
		return 3
	}
	if s[0] == "h2" {
		return 2
	}
	return 1
}

// func getV2RayXHTTPBaseOptions(extraConfig map[string]any) option.V2RayXHTTPBaseOptions {
// 	opts := option.V2RayXHTTPBaseOptions{}
// 	if headers, ok := extraConfig["headers"]; ok {
// 		if headersMap, ok := headers.(map[string]string); ok {
// 			opts.Headers = headersMap
// 		}
// 	}

// 	if noGRPCHeader, ok := extraConfig["noGRPCHeader"]; ok {
// 		if noGRPCHeaderb, ok := noGRPCHeader.(bool); ok {
// 			opts.NoGRPCHeader = noGRPCHeaderb
// 		}
// 	}
// 	if noSSEHeader, ok := extraConfig["noSSEHeader"]; ok {
// 		if noSSEHeaderb, ok := noSSEHeader.(bool); ok {
// 			opts.NoGRPCHeader = noSSEHeaderb
// 		}
// 	}

//		if scMaxBufferedPosts, ok := extraConfig["scMaxBufferedPosts"]; ok {
//			if scMaxBufferedPosti, ok := scMaxBufferedPosts.(int); ok {
//				opts.ScMaxBufferedPosts = int64(scMaxBufferedPosti)
//			}
//		}
//	}
//
// getDialerOptions: the link's fragment, and TCP Fast Open only when the link asks for it with
// tfo=1 (or tcp_fast_open=1). Off otherwise: a SYN that carries data is dropped by many servers,
// ISPs and DPI boxes, so a link with it on never connected there (it was on for every link
// without a fragment in 96b1d62, by mistake). A fragment needs TFO off, so it wins over tfo.
func getDialerOptions(decoded map[string]string) option.DialerOptions {
	fragment := getFragmentOptions(decoded)
	return T.DialerOptions{
		AbstractDialerOptions: T.AbstractDialerOptions{
			TCPFastOpen: !fragment.Enabled && toBool(getOneOfN(decoded, "", "tfo", "tcp_fast_open"), false),
		},
		TLSFragment: fragment,
		FinalMask:   kcpFinalMask(decoded),
	}
}

func decodeBase64IfNeeded(b64string string) (string, error) {

	decodedBytes, err := decodeBase64FaultTolerant(b64string)

	if err != nil {
		return b64string, err
	}

	return string(decodedBytes), nil
}

func toInt(s string) int {
	i, _ := strconv.Atoi(s)
	return i
}

func toBool(s string, def bool) bool {
	switch strings.ToLower(s) {
	case "true":
		return true
	case "1":
		return true
	case "yes":
		return true
	case "on":
		return true
	case "false":
		return false
	case "0":
		return false
	case "no":
		return false
	case "off":
		return false
	default:
		return def
	}
}
func toIntN(s string) *int {
	i, err := strconv.Atoi(s)
	if err != nil {
		return nil
	}
	return &i
}

func toFloatN(s string) *float64 {
	i, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return nil
	}
	return &i
}
func toUInt16(s string, defaultPort uint16) uint16 {
	val, err := strconv.ParseInt(s, 10, 17)
	if err != nil {
		// fmoption.Printf("err %v", err)
		// handle the error appropriately; here we return 0
		return defaultPort
	}
	return uint16(val)
}

func toInt16(s string, defaultPort int16) int16 {
	val, err := strconv.ParseInt(s, 10, 17)
	if err != nil {
		// fmoption.Printf("err %v", err)
		// handle the error appropriately; here we return 0
		return defaultPort
	}
	return int16(val)
}

func isIPOnly(s string) bool {
	return net.ParseIP(s) != nil
}

func getOneOf(dic map[string]string, headers ...string) (string, error) {
	for _, h := range headers {
		if str, ok := dic[normalizeStr(h)]; ok {
			return str, nil
		}
	}
	return "", fmt.Errorf("not found")
}

func getOneOfN(dic map[string]string, defaultval string, headers ...string) string {
	for _, h := range headers {
		if str, ok := dic[normalizeStr(h)]; ok {
			return str
		}
	}
	return defaultval
}

// linkECHOptions reads ECH from a link's ech value and its ech_query_server_name: nil when both are
// missing or ech is off ("0", "false"), otherwise getECHOptions of the value, with the domain to
// query for the config when one is given.
func linkECHOptions(value string, queryServerName string) *option.OutboundECHOptions {
	value, queryServerName = strings.TrimSpace(value), strings.TrimSpace(queryServerName)
	if !toBool(value, true) || (value == "" && queryServerName == "") {
		return nil
	}
	return ECHOptions(value, queryServerName)
}

// ECHOptions is ECH that is on, with a base64 config or the domain to query for one, when given.
func ECHOptions(config string, queryServerName string) *option.OutboundECHOptions {
	options := getECHOptions(config)
	if queryServerName = strings.TrimSpace(queryServerName); queryServerName != "" {
		options.QueryServerName = queryServerName
	}
	return options
}

// getECHOptions reads a link's ech=, Xray's echConfigList: a base64 ECHConfigList (or its PEM), or a DNS server to
// fetch it from by an HTTPS record ("udp://1.1.1.1", "https://1.1.1.1/dns-query"), optionally after the domain to
// query instead of the server name ("cloudflare-ech.com+udp://1.1.1.1"). sing-box fetches it through its own DNS,
// so the DNS server is not used; a short value ("1") only enables ECH, fetched for the server name.
func getECHOptions(value string) *option.OutboundECHOptions {
	options := &option.OutboundECHOptions{Enabled: true}
	value = strings.TrimSpace(value)
	if scheme := strings.Index(value, "://"); scheme >= 0 {
		// a "+" read as a space from an unescaped link
		if plus := strings.LastIndexAny(value[:scheme], "+ "); plus >= 0 {
			options.QueryServerName = strings.TrimSpace(value[:plus])
		}
		return options
	}
	if len(value) > 5 {
		if !strings.Contains(value, "-----BEGIN ECH CONFIGS-----") {
			// a "+" of base64 read as a space from an unescaped link
			value = "-----BEGIN ECH CONFIGS-----\n" + strings.ReplaceAll(value, " ", "+") + "\n-----END ECH CONFIGS-----"
		}
		options.Config = badoption.Listable[string]{value}
	}
	return options
}
