package ray2sing

import (
	T "github.com/sagernet/sing-box/option"
)

func VlessSingbox(vlessURL string) (*T.Outbound, error) {
	u, err := ParseUrl(vlessURL, 443)
	if err != nil {
		return nil, err
	}
	decoded := u.Params
	// fmt.Printf("Port %v deco=%v", port, decoded)
	transportOptions, err := getTransportOptions(decoded)
	if err != nil {
		return nil, err
	}

	tlsOptions := getTLSOptions(decoded)
	if tlsOptions.TLS != nil && isReality(decoded) {
		tlsOptions.TLS.Reality = getRealityOptions(decoded)
	}

	// VLESS encryption (e.g. mlkem768x25519plus...); "none" is the plain protocol
	encryption := decoded["encryption"]
	if encryption == "none" {
		encryption = ""
	}

	packetEncoding := normalizePacketEncoding(decoded["packetencoding"])

	return &T.Outbound{
		Tag:  u.Name,
		Type: "vless",
		Options: &T.VLESSOutboundOptions{
			DialerOptions:               getDialerOptions(decoded),
			ServerOptions:               u.GetServerOption(),
			UUID:                        u.Username,
			PacketEncoding:              &packetEncoding,
			Flow:                        decoded["flow"],
			Encryption:                  encryption,
			OutboundTLSOptionsContainer: tlsOptions,
			Transport:                   transportOptions,
			Multiplex:                   getMuxOptions(decoded),
		},
	}, nil
}

// writeVlessLink is the other half of VlessSingbox.
func writeVlessLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.VLESSOutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := newShareLink("vless", out.Tag, options.ServerOptions)
	link.user = options.UUID
	encryption := options.Encryption
	if encryption == "" {
		encryption = "none"
	}
	link.set("encryption", encryption)
	link.set("flow", options.Flow)
	if options.PacketEncoding != nil {
		switch *options.PacketEncoding {
		case "": // the links' default is xudp, as the core's
			link.set("packetEncoding", "none")
		case "packetaddr":
			link.set("packetEncoding", "packet")
		}
	}
	return link, link.setStream(options.DialerOptions, options.Transport, options.TLS, options.Multiplex, options.Server)
}
