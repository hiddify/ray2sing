package ray2sing

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	T "github.com/sagernet/sing-box/option"

	"encoding/json"
)

func decodeVmess(vmessConfig string) (map[string]string, error) {
	// the "@" of a server, not one of the name: vmess://BASE64#@channel
	_, body, _ := strings.Cut(vmessConfig, "://")
	if i := strings.IndexAny(body, "{?#"); i >= 0 {
		body = body[:i]
	}
	if strings.Contains(body, "@") {
		return decodeVmessURL(vmessConfig)
	}
	decodedData, name, err := vmessJSON(vmessConfig)
	if err != nil {
		return nil, err
	}
	var data map[string]interface{}
	// only the first value: some links have text after it
	if err = json.NewDecoder(strings.NewReader(decodedData)).Decode(&data); err != nil {
		return nil, err
	}
	strdata := convertToStrings(data)
	if strdata["ps"] == "" {
		strdata["ps"] = name
	}
	if insecure, ok := strdata["allowInsecure"]; ok { // the keys of the JSON are not normalized
		strdata["allowinsecure"] = insecure
	}
	cleanLinkValues(strdata)
	return strdata, nil
}

// vmessJSON gives the JSON of a vmess link, in base64 or as it is, and the name after its "#".
func vmessJSON(link string) (content string, name string, err error) {
	_, body, _ := strings.Cut(link, "://")
	body = strings.TrimSpace(body)
	if !strings.HasPrefix(body, "{") {
		if i := strings.IndexAny(body, "?#"); i >= 0 {
			_, name, _ = strings.Cut(body[i:], "#")
			if unescaped, err := url.PathUnescape(name); err == nil {
				name = unescaped
			}
			body = body[:i]
		}
		if unescaped, err := url.PathUnescape(body); err == nil {
			body = unescaped
		}
		body, err = decodeBase64FaultTolerant(strings.Join(strings.Fields(body), ""))
	}
	return strings.TrimPrefix(body, "\ufeff"), name, err
}

// decodeVmessURL reads vmess://uuid@host:port?type=ws&security=tls#name, the form of the vless links,
// as the fields of the vmess JSON.
func decodeVmessURL(link string) (map[string]string, error) {
	u, err := ParseUrl(link, 443)
	if err != nil {
		return nil, err
	}
	decoded := u.Params
	decoded["net"] = linkNetwork(decoded)
	decoded["type"] = decoded["headertype"]
	decoded["add"] = u.Hostname
	decoded["port"] = strconv.Itoa(int(u.Port))
	decoded["id"] = u.Username
	decoded["ps"] = u.Name
	decoded["packetEncoding"] = decoded["packetencoding"]
	if decoded["scy"] == "" {
		decoded["scy"] = decoded["encryption"]
	}
	if decoded["aid"] == "" {
		decoded["aid"] = decoded["alterid"]
	}
	return decoded, nil
}

func convertToStrings(data map[string]interface{}) map[string]string {
	stringMap := make(map[string]string)
	for key, value := range data {
		switch v := value.(type) {
		case nil:
			// JSON null: treat as absent instead of the literal "<nil>"
			continue
		case string:
			stringMap[key] = v
		case float64:
			stringMap[key] = strconv.Itoa(int(v))
		// case map[string]interface{}:
		// 	stringMap[key] = convertToStrings(v)

		default:
			stringMap[key] = fmt.Sprintf("%v", v)
		}
	}
	return stringMap

}

func VmessSingbox(vmessURL string) (*T.Outbound, error) {
	decoded, err := decodeVmess(vmessURL)
	if err != nil {
		return nil, err
	}

	port := toUInt16(decoded["port"], 443)
	transportOptions, err := getTransportOptions(decoded)
	if err != nil {
		return nil, err
	}
	security := vmessSecurity(decoded["scy"])
	packetEncoding := normalizePacketEncoding(decoded["packetEncoding"])
	tlsOptions := getTLSOptions(decoded)
	if tlsOptions.TLS != nil && isReality(decoded) {
		tlsOptions.TLS.Reality = getRealityOptions(decoded)
	}
	return &T.Outbound{
		Tag:  decoded["ps"],
		Type: "vmess",
		Options: &T.VMessOutboundOptions{
			DialerOptions: getDialerOptions(decoded),
			ServerOptions: T.ServerOptions{
				Server:     decoded["add"],
				ServerPort: port,
			},
			UUID:                        decoded["id"],
			Security:                    security,
			AlterId:                     toInt(decoded["aid"]),
			GlobalPadding:               false,
			AuthenticatedLength:         true,
			PacketEncoding:              packetEncoding,
			OutboundTLSOptionsContainer: tlsOptions,
			Transport:                   transportOptions,
			Multiplex:                   getMuxOptions(decoded),
		},
	}, nil
}

// vmessSecurity is the cipher of a link's scy, as Xray reads it: anything it does not know is auto. That
// goes for none and zero as well since v26.12.22, whose server refuses both, so links from before
// connected to no updated server. Every VMess server takes the ciphers of auto.
func vmessSecurity(scy string) string {
	switch scy = strings.ToLower(strings.TrimSpace(scy)); scy {
	case "aes-128-gcm", "chacha20-poly1305":
		return scy
	default:
		return "auto"
	}
}

// vmessFields are the names of parameters in the JSON of a vmess link where they are not those of other links.
// The rest are written as normalizeStr makes them, which is how they are looked up.
var vmessFields = map[string]string{"type": "net", "headerType": "type", "security": "tls", "serviceName": "path", "seed": "path",
	"packetEncoding": "packetEncoding", "allowInsecure": "allowInsecure"}

// writeVmessLink is the other half of VmessSingbox: the JSON of v2rayN in base64.
func writeVmessLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.VMessOutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := &shareLink{scheme: "vmess"}
	if err := link.setStream(options.DialerOptions, options.Transport, options.TLS, options.Multiplex, options.Server); err != nil {
		return nil, err
	}
	switch options.PacketEncoding {
	case "":
		link.set("packetEncoding", "none")
	case "packetaddr":
		link.set("packetEncoding", "packet")
	}
	security := options.Security
	if security == "" {
		security = "auto"
	}
	fields := map[string]string{
		"v": "2", "ps": out.Tag, "add": options.Server, "port": strconv.Itoa(int(options.ServerPort)), "id": options.UUID,
		"aid": strconv.Itoa(options.AlterId), "scy": security, "net": "", "type": "none", "host": "", "path": "", "tls": "", "sni": "",
	}
	for _, param := range link.params {
		if param.key == "mode" && link.get("type") == "grpc" {
			fields["type"] = param.value
			continue
		}
		key, ok := vmessFields[param.key]
		if !ok {
			key = normalizeStr(param.key)
		}
		fields[key] = param.value
	}
	content, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	return &shareLink{scheme: "vmess", body: base64.StdEncoding.EncodeToString(content)}, nil
}
