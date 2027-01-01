package ray2sing

import (
	"encoding/json"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// linkNetwork is the transport of a vless, trojan or vmess link, by one name: vmess has it in net
// (its type is the header), the others in type.
func linkNetwork(decoded map[string]string) string {
	net := decoded["net"]
	if net == "" {
		net = decoded["type"]
	}
	net, _, _ = strings.Cut(strings.ToLower(net), ";") // parameters separated by ";", which are not read
	switch net = strings.TrimSpace(net); net {
	case "", "raw", "none", "---", "null":
		return "tcp"
	case "mkcp":
		return "kcp"
	case "splithttp": // the name XHTTP had before Xray 24.11
		return "xhttp"
	case "h2", "http2":
		return "http"
	case "websocket":
		return "ws"
	case "gun", "multi":
		return "grpc"
	case "http-upgrade", "http_upgrade":
		return "httpupgrade"
	}
	return net
}

// kcpHeaders are the mKCP headers of a link and the names finalmask has for them; an unknown one is
// no header, as in v2rayN.
var kcpHeaders = map[string]string{
	"":             "",
	"none":         "",
	"dns":          "dns",
	"dtls":         "dtls",
	"srtp":         "srtp",
	"utp":          "utp",
	"wechat-video": "wechat",
	"wechat":       "wechat",
	"wireguard":    "wireguard",
}

func kcpHeader(decoded map[string]string) string {
	header := decoded["headertype"]
	if header == "" && decoded["net"] != "" { // vmess
		header = decoded["type"]
	}
	return strings.ToLower(header)
}

func getKCPTransport(decoded map[string]string) *option.V2RayTransportOptions {
	return &option.V2RayTransportOptions{
		Type: C.V2RayTransportTypeKCP,
		KCPOptions: option.V2RayKCPOptions{
			MTU: uint32(max(toInt(decoded["mtu"]), 0)),
			TTI: uint32(max(toInt(decoded["tti"]), 0)),
		},
	}
}

// kcpFinalMask is what the header and the seed of an mKCP link are since Xray 26: finalmask UDP
// masks, in the order v2rayN and v2rayNG write them. Without a seed mKCP had a checksum of its own,
// the mkcp-legacy mask with no settings, which a server of such a link expects. A link with fm=
// names its masks itself, see applyFinalMask.
func kcpFinalMask(decoded map[string]string) *option.FinalMaskOptions {
	if linkNetwork(decoded) != "kcp" {
		return nil
	}
	mask := func(header, value string) option.FinalMaskItem {
		settings := map[string]string{}
		if header != "" {
			settings["header"] = header
		}
		if value != "" {
			settings["value"] = value
		}
		content, _ := json.Marshal(settings)
		return option.FinalMaskItem{Type: "mkcp-legacy", Settings: content}
	}
	seed := decoded["seed"]
	if seed == "" && decoded["net"] != "" { // vmess
		seed = decoded["path"]
	}
	masks := []option.FinalMaskItem{mask("", seed)}
	if header := kcpHeaders[kcpHeader(decoded)]; header != "" {
		domain := ""
		if header == "dns" {
			domain = decoded["host"]
		}
		masks = append(masks, mask(header, domain))
	}
	return &option.FinalMaskOptions{UDP: masks}
}

// kcpLinkMask is the other half of kcpFinalMask: the headerType, the host and the seed that stand for the masks
// of mask. ok is false when they are not those of such a link, which then has them in fm=.
func kcpLinkMask(mask *option.FinalMaskOptions) (header, domain, seed string, ok bool) {
	if mask == nil || len(mask.TCP) > 0 || len(mask.UDP) == 0 || len(mask.UDP) > 2 {
		return "", "", "", false
	}
	for i, item := range mask.UDP {
		var settings map[string]string
		if item.Type != "mkcp-legacy" || len(item.Settings) > 0 && json.Unmarshal(item.Settings, &settings) != nil {
			return "", "", "", false
		}
		if i == 0 {
			seed = settings["value"]
		} else {
			header, domain = settings["header"], settings["value"]
		}
		if (settings["header"] != "") != (i == 1) {
			return "", "", "", false
		}
	}
	if domain != "" && header != "dns" {
		return "", "", "", false
	}
	if header == "wechat" {
		header = "wechat-video"
	}
	return header, domain, seed, true
}
