package ray2sing

import (
	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
)

// SnellSingbox parses snell://psk@host:port/?version=4&obfs=http|tls&obfs-host=...#name
// https://manual.nssurge.com/policies/snell.html
func SnellSingbox(snellURL string) (*T.Outbound, error) {
	u, err := ParseUrl(snellURL, 443)
	if err != nil {
		return nil, err
	}
	decoded := u.Params
	// snell://psk@host (legacy) or snell://userkey@host?psk=... (panel multi-user)
	psk := decoded["psk"]
	userKey := getOneOfN(decoded, "", "userkey")
	if psk == "" {
		psk = u.Username
	} else if userKey == "" && u.Username != "" {
		userKey = u.Username
	}
	version := toInt(getOneOfN(decoded, "4", "version"))
	if version == 5 {
		// A Snell v5 server speaks v4 to v4 clients, and v5 adds no client side but the QUIC proxy, which
		// sing-snell does not have: sing-box's outbound takes version 4 or 6, so a v5 server's link, the one
		// snell-server v5 users share, is read as version 4.
		version = 4
	}
	options := &T.SnellOutboundOptions{
		Version: version,
		AbstractSnellOutboundOptions: T.AbstractSnellOutboundOptions{
			DialerOptions: getDialerOptions(decoded),
			ServerOptions: u.GetServerOption(),
			PSK:           psk,
			UserKey:       userKey,
			Reuse:         toBool(decoded["reuse"], false),
		},
	}
	switch options.Version {
	case 4:
		options.ObfsOptions = T.SnellObfsClientOptions{
			ObfsMode: getOneOfN(decoded, "", "obfs", "obfsmode"),
			ObfsHost: getOneOfN(decoded, "", "obfshost"),
		}
	case 6:
		options.V6Options = T.SnellV6Options{Mode: decoded["mode"]}
	}
	return &T.Outbound{
		Type:    C.TypeSnell,
		Tag:     u.Name,
		Options: options,
	}, nil
}

// writeSnellLink is the other half of SnellSingbox.
func writeSnellLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.SnellOutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := newShareLink("snell", out.Tag, options.ServerOptions)
	if options.UserKey == "" {
		link.user = options.PSK
	} else {
		link.user = options.UserKey
		link.set("psk", options.PSK)
	}
	link.setInt("version", options.Version)
	link.set("obfs", options.ObfsOptions.ObfsMode)
	link.set("obfs-host", options.ObfsOptions.ObfsHost)
	link.set("mode", options.V6Options.Mode)
	link.setBool("reuse", options.Reuse)
	link.setDialer(options.DialerOptions)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
