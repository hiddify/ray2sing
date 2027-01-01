package ray2sing

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// linkKey restores a base64 key of a link query: url.Values decodes an unescaped "+" as a space.
func linkKey(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), " ", "+")
}

// awgHeaderProtectionKey returns the key as the 64 hex digits amneziawg-go reads; links and
// configs also write it in base64, like the other WireGuard keys.
func awgHeaderProtectionKey(s string) string {
	s = linkKey(s)
	if len(s) == 64 {
		if _, err := hex.DecodeString(s); err == nil {
			return s
		}
	}
	if key, err := base64.StdEncoding.DecodeString(s); err == nil && len(key) == 32 {
		return hex.EncodeToString(key)
	}
	return s
}

// persistentKeepalive reads a PersistentKeepalive in seconds. 3x-ui writes a range such as
// "15-25" for a randomised keepalive; the endpoint takes one interval, so it keeps the lower
// bound, which keeps the NAT mapping alive at least as often as the server expects.
func persistentKeepalive(value string) uint16 {
	value = strings.TrimSpace(value)
	if low, _, ok := strings.Cut(value, "-"); ok {
		value = strings.TrimSpace(low)
	}
	v, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(v)
}

// awgBool reads an AmneziaWG 3.1 flag. amneziawg-tools writes "on" or "off" in a .conf and also
// reads a number (true when not 0); links write true or false.
func awgBool(value string) bool {
	if n, err := strconv.ParseUint(value, 10, 32); err == nil {
		return n != 0
	}
	return toBool(value, false)
}

// setAwg3Option sets an AmneziaWG 3.x value from a normalized key (see normalizeStr), as a link
// or a .conf writes it. It returns false for any other key.
func setAwg3Option(awg *T.AwgOptions, key, value string) bool {
	value = strings.TrimSpace(value)
	switch key {
	case "headerprotectionkey":
		awg.HeaderProtectionKey = awgHeaderProtectionKey(value)
	case "contentpaddingaddition":
		awg.ContentPaddingAddition = T.AwgRange(value)
	case "rekeyaftertime":
		awg.RekeyAfterTime = T.AwgRange(value)
	case "rekeytimeout":
		awg.RekeyTimeout = T.AwgRange(value)
	case "rejectaftertime":
		awg.RejectAfterTime = T.AwgRange(value)
	case "keepalivetimeout":
		awg.KeepaliveTimeout = T.AwgRange(value)
	case "maxhandshakeattempts":
		awg.MaxHandshakeAttempts = T.AwgRange(value)
	case "randomtrailers":
		awg.RandomTrailers = awgBool(value)
	case "disablecookies":
		awg.DisableCookies = awgBool(value)
	default:
		return false
	}
	return true
}

// parsePrefixes reads the comma separated addresses of a link or a .conf. A bare address is that one
// address, /32 or /128 for IPv6, as wg-quick reads it; an empty item (a comma at the end) is none.
func parsePrefixes(raw string) (badoption.Listable[netip.Prefix], error) {
	var out []netip.Prefix
	for _, s := range splitList(raw) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			addr, err2 := netip.ParseAddr(s)
			if err2 != nil {
				return nil, fmt.Errorf("invalid %s: %w", raw, err)
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		out = append(out, p)
	}
	return badoption.Listable[netip.Prefix](out), nil
}

func AWGSingboxTxt(content string) (*T.Endpoint, error) {

	var (
		privateKey                         string
		mtu                                uint32
		addresses                          []netip.Prefix
		jc, jmin, jmax                     int
		s1, s2, s3, s4                     int
		h1, h2, h3, h4, i1, i2, i3, i4, i5 string

		peers []T.WireGuardPeer
		awg3  T.AwgOptions // the AmneziaWG 3.x values
	)

	section := ""
	name := ""

	lines := strings.Split(content, "\n")
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		// Section header
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(strings.Trim(line, "[]")))
			if section == "peer" {
				peers = append(peers, T.WireGuardPeer{})
			}
			continue
		}

		// key = value
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])

		switch section {
		case "interface":
			switch strings.ToLower(key) { // as WireGuard's own tools, in any case
			case "name": // the "# Name" comment, see confNamePattern
				name = val
			case "privatekey":
				privateKey = val
			case "mtu":
				v, _ := strconv.Atoi(val)
				mtu = uint32(v)

			case "address":
				prefixes, err := parsePrefixes(val)
				if err != nil {
					return nil, fmt.Errorf("invalid Address: %w", err)
				}
				addresses = append(addresses, prefixes...)
			case "jc":
				jc, _ = strconv.Atoi(val)
			case "jmin":
				jmin, _ = strconv.Atoi(val)
			case "jmax":
				jmax, _ = strconv.Atoi(val)

			case "s1":
				s1, _ = strconv.Atoi(val)
			case "s2":
				s2, _ = strconv.Atoi(val)
			case "s3":
				s3, _ = strconv.Atoi(val)
			case "s4":
				s4, _ = strconv.Atoi(val)
			case "h1":
				h1 = val
			case "h2":
				h2 = val
			case "h3":
				h3 = val
			case "h4":
				h4 = val
			case "i1":
				i1 = val
			case "i2":
				i2 = val
			case "i3":
				i3 = val
			case "i4":
				i4 = val
			case "i5":
				i5 = val
			default:
				setAwg3Option(&awg3, normalizeStr(key), val)
			}

		case "peer":
			peer := &peers[len(peers)-1]
			switch strings.ToLower(key) { // as WireGuard's own tools, in any case
			case "publickey":
				peer.PublicKey = val
			case "presharedkey":
				peer.PreSharedKey = val

			case "allowedips":
				prefixes, err := parsePrefixes(val)
				if err != nil {
					return nil, fmt.Errorf("invalid AllowedIPs: %w", err)
				}
				peer.AllowedIPs = append(peer.AllowedIPs, prefixes...)

			case "endpoint":
				host, portStr, err := net.SplitHostPort(val)
				if err != nil {
					return nil, fmt.Errorf("invalid Endpoint: %w", err)
				}
				port, err := strconv.Atoi(portStr)
				if err != nil {
					return nil, fmt.Errorf("invalid Endpoint port: %w", err)
				}
				peer.Address = host
				peer.Port = uint16(port)

			case "persistentkeepalive":
				peer.PersistentKeepaliveInterval = persistentKeepalive(val)
			case "reserved": // WARP generators write the client id so
				for _, part := range strings.Split(val, ",") {
					if num, err := strconv.ParseUint(strings.TrimSpace(part), 10, 8); err == nil {
						peer.Reserved = append(peer.Reserved, uint8(num))
					}
				}
			}
		}
	}

	if privateKey == "" {
		return nil, errors.New("missing PrivateKey")
	}

	server := slices.IndexFunc(peers, func(peer T.WireGuardPeer) bool { return peer.Address != "" && peer.Port != 0 })
	if server < 0 {
		return nil, errors.New("missing peer Endpoint")
	}
	if !slices.ContainsFunc(peers, func(peer T.WireGuardPeer) bool { return len(peer.AllowedIPs) > 0 }) {
		peers[server].AllowedIPs = T.LegacyListable[netip.Prefix]{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	}
	// nothing is ever sent to a peer without addresses, and the endpoint refuses one
	peers = slices.DeleteFunc(peers, func(peer T.WireGuardPeer) bool { return len(peer.AllowedIPs) == 0 })
	awg := T.AwgOptions{
		Jc:   jc,
		Jmin: jmin,
		Jmax: jmax,

		S1: s1,
		S2: s2,
		S3: s3,
		S4: s4,
		H1: h1,
		H2: h2,
		H3: h3,
		H4: h4,

		I1: i1,
		I2: i2,
		I3: i3,
		I4: i4,
		I5: i5,

		HeaderProtectionKey:    awg3.HeaderProtectionKey,
		ContentPaddingAddition: awg3.ContentPaddingAddition,
		RekeyAfterTime:         awg3.RekeyAfterTime,
		RekeyTimeout:           awg3.RekeyTimeout,
		RejectAfterTime:        awg3.RejectAfterTime,
		KeepaliveTimeout:       awg3.KeepaliveTimeout,
		MaxHandshakeAttempts:   awg3.MaxHandshakeAttempts,
		RandomTrailers:         awg3.RandomTrailers,
		DisableCookies:         awg3.DisableCookies,
	}
	wg := T.WireGuardEndpointOptions{
		PrivateKey: privateKey,
		Address:    badoption.Listable[netip.Prefix](addresses),
		MTU:        mtu,
		Peers:      peers,
	}
	if !awg.IsAvailble() {
		if name == "" {
			name = "wireguard"
		}
		wg.Noise = defaultWireguardNoiseOptions()
		return amneziaWireGuardEndpoint(name, wg, awg), nil
	}
	if name == "" {
		name = "awg"
	}
	return amneziaWireGuardEndpoint(name, wg, awg), nil
}

func AWGSingbox(raw string) (*T.Endpoint, error) {
	content := raw
	splt := strings.SplitN(raw, "://", 2)
	if len(splt) == 2 {
		d, _ := decodeBase64IfNeeded(splt[1])
		raw = splt[0] + "://" + d
		content = d
	}
	u, err := ParseUrl(raw, 0)

	if err != nil || len(u.Params) == 0 {
		if end, err2 := AWGSingboxTxt(content); err2 == nil {
			return end, nil
		}
		return nil, err
	}
	// "obfs=amneziawg&obfsParam={...}": the AmneziaWG values as a JSON object, as sing-box based
	// clients (Karing, ...) export them
	if param, ok := u.Params["obfsparam"]; ok {
		var values map[string]any
		if err := json.Unmarshal([]byte(param), &values); err != nil {
			return nil, fmt.Errorf("invalid obfsParam: %w", err)
		}
		for key, value := range values {
			key = normalizeStr(key)
			if _, exists := u.Params[key]; !exists {
				u.Params[key] = fmt.Sprint(value)
			}
		}
	}

	getInt := func(key string) int {
		if v, ok := u.Params[key]; ok {
			i, _ := strconv.Atoi(v)
			return i
		}
		return 0
	}

	addresses, err := parsePrefixes(getOneOfN(u.Params, "", "ip", "address", "localaddress"))
	if err != nil {
		return nil, err
	}

	allowedIPs, err := parsePrefixes(getOneOfN(u.Params, "", "allowedips"))
	if err != nil {
		return nil, err
	}
	if len(allowedIPs) == 0 {
		allowedIPs = badoption.Listable[netip.Prefix]([]netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"),
		})
	}

	peer := T.AwgPeerOptions{
		Address:                     u.Hostname,
		Port:                        u.Port,
		PublicKey:                   linkKey(getOneOfN(u.Params, "", "peerpublickey", "publickey", "pub", "peerpub", "peerpk")),
		PresharedKey:                linkKey(getOneOfN(u.Params, "", "presharedkey", "psk")),
		AllowedIPs:                  allowedIPs,
		PersistentKeepaliveInterval: persistentKeepalive(getOneOfN(u.Params, "", "keepalive", "persistentkeepaliveinterval", "persistentkeepalive")),
	}
	pk := linkKey(getOneOfN(u.Params, "", "privatekey", "pk"))
	if pk == "" {
		pk = u.Username
	}
	if pk == "" {
		return nil, errors.New("missing private_key")
	}
	if peer.PublicKey == "" {
		return nil, errors.New("missing peer_public_key")
	}
	opts := T.AwgEndpointOptions{

		PrivateKey: pk,
		Address:    addresses,

		Awg: T.AwgOptions{
			Jc:   getInt("jc"),
			Jmin: getInt("jmin"),
			Jmax: getInt("jmax"),

			S1: getInt("s1"),
			S2: getInt("s2"),
			S3: getInt("s3"),
			S4: getInt("s4"),
			H1: getOneOfN(u.Params, "", "h1"),
			H2: getOneOfN(u.Params, "", "h2"),
			H3: getOneOfN(u.Params, "", "h3"),
			H4: getOneOfN(u.Params, "", "h4"),

			I1: getOneOfN(u.Params, "", "i1"),
			I2: getOneOfN(u.Params, "", "i2"),
			I3: getOneOfN(u.Params, "", "i3"),
			I4: getOneOfN(u.Params, "", "i4"),
			I5: getOneOfN(u.Params, "", "i5"),
		},
		Peers: []T.AwgPeerOptions{peer},
	}
	for key, value := range u.Params {
		setAwg3Option(&opts.Awg, key, value)
	}
	if mtuStr, ok := u.Params["mtu"]; ok {
		if mtu, err := strconv.ParseUint(mtuStr, 10, 32); err == nil {
			opts.MTU = uint32(mtu)
		}
	}
	isAwg := opts.Awg.IsAvailble()
	wgopts := T.WireGuardEndpointOptions{
		PrivateKey: opts.PrivateKey,
		Address:    opts.Address,
		Peers: []T.WireGuardPeer{
			T.WireGuardPeer{
				Address:                     peer.Address,
				Port:                        peer.Port,
				PreSharedKey:                peer.PresharedKey,
				PublicKey:                   peer.PublicKey,
				AllowedIPs:                  T.LegacyListable[netip.Prefix](peer.AllowedIPs),
				PersistentKeepaliveInterval: peer.PersistentKeepaliveInterval,
			},
		},
		MTU:   uint32(toInt(getOneOfN(u.Params, "1280", "mtu"))),
		Noise: getWireGuardNoise(u.Params, false),
	}
	if isAwg {
		wgopts.MTU = opts.MTU
	} else {
		wgopts.FinalMask = wireGuardNoiseMask(u.Params) // the link's fm= takes its place
	}
	if rotation := getOneOfN(u.Params, "", "wrotation", "port_rotation"); rotation != "" {
		packets, err := strconv.Atoi(rotation)
		switch {
		case isAwg:
			wgopts.FieldErrors = append(wgopts.FieldErrors, T.FieldError{Field: "wrotation", Reason: "only for WireGuard, not for AmneziaWG"})
		case err != nil || packets < 0:
			wgopts.FieldErrors = append(wgopts.FieldErrors, T.FieldError{Field: "wrotation", Reason: "not a number of packets"})
		default:
			wgopts.PortRotation = packets
		}
	}
	if reservedStr, ok := u.Params["reserved"]; ok {
		reservedParts := strings.Split(reservedStr, ",")
		for _, part := range reservedParts {
			num, err := strconv.ParseUint(part, 10, 8)
			if err != nil {
				return nil, err // Handle the error appropriately
			}
			wgopts.Peers[0].Reserved = append(wgopts.Peers[0].Reserved, uint8(num))
		}
	}
	if workerStr, ok := u.Params["workers"]; ok {
		if workers, err := strconv.Atoi(workerStr); err == nil {
			wgopts.Workers = workers
		}
	}
	tag := u.Name
	if tag == "" {
		tag = "WG"
		if isAwg {
			tag = "AWG"
		}
	}
	return amneziaWireGuardEndpoint(tag, wgopts, opts.Awg), nil
}

// writeWireGuardLink is the other half of AWGSingbox for a WireGuard endpoint.
func writeWireGuardLink(out *T.Endpoint) (*shareLink, error) {
	options, err := optionsOf[T.WireGuardEndpointOptions](out.Options)
	if err != nil {
		return nil, err
	}
	if len(options.Peers) != 1 {
		return nil, fmt.Errorf("a link has one peer, this has %d", len(options.Peers))
	}
	peer := options.Peers[0]
	link := &shareLink{scheme: "wireguard", name: out.Tag, user: options.PrivateKey, host: peer.Address, port: peer.Port}
	link.set("publickey", peer.PublicKey)
	link.set("presharedkey", peer.PreSharedKey)
	link.setPeer(options.Address, peer.AllowedIPs, peer.PersistentKeepaliveInterval, peer.Reserved)
	mtu := options.MTU
	if mtu == 0 {
		mtu = defaultWireGuardMTU // a link without one has another default
	}
	link.setInt("mtu", int(mtu))
	link.setInt("workers", options.Workers)
	link.setInt("wrotation", options.PortRotation)
	if noise := options.Noise.FakePacket; len(noise.Packets) > 0 && len(peer.Reserved) > 0 {
		link.setNoiseAsAWG(noise)
	} else {
		link.setWireGuardNoise(noise)
	}
	link.setFinalMask(options.FinalMask, nil)
	if options.AWG != nil {
		link.setAWG(*options.AWG)
	}
	return link, nil
}

// defaultWireGuardMTU is the MTU of a WireGuard or AmneziaWG endpoint that names none.
const defaultWireGuardMTU = 1408

// writeAwgLink is the other half of AWGSingbox for an AmneziaWG endpoint.
func writeAwgLink(out *T.Endpoint) (*shareLink, error) {
	options, err := optionsOf[T.AwgEndpointOptions](out.Options)
	if err != nil {
		return nil, err
	}
	if len(options.Peers) != 1 {
		return nil, fmt.Errorf("a link has one peer, this has %d", len(options.Peers))
	}
	peer := options.Peers[0]
	link := &shareLink{scheme: "awg", name: out.Tag, user: options.PrivateKey, host: peer.Address, port: peer.Port}
	link.set("publickey", peer.PublicKey)
	link.set("presharedkey", peer.PresharedKey)
	link.setPeer(options.Address, peer.AllowedIPs, peer.PersistentKeepaliveInterval, peer.Reserved)
	link.setInt("mtu", int(options.MTU))
	link.setAWG(options.Awg)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}

func (l *shareLink) setPeer(addresses, allowedIPs []netip.Prefix, keepalive uint16, reserved []uint8) {
	l.setPrefixes("address", addresses)
	if allowed := strings.Join(prefixTexts(allowedIPs), ","); allowed != "0.0.0.0/0,::/0" { // what a link without them has
		l.set("allowedips", allowed)
	}
	l.setInt("keepalive", int(keepalive))
	var bytes []string
	for _, b := range reserved {
		bytes = append(bytes, strconv.Itoa(int(b)))
	}
	l.setList("reserved", bytes)
}

// setAWG writes the AmneziaWG values.
func (l *shareLink) setAWG(awg T.AwgOptions) {
	l.setInt("jc", awg.Jc)
	l.setInt("jmin", awg.Jmin)
	l.setInt("jmax", awg.Jmax)
	l.setInt("s1", awg.S1)
	l.setInt("s2", awg.S2)
	l.setInt("s3", awg.S3)
	l.setInt("s4", awg.S4)
	l.set("h1", awg.H1)
	l.set("h2", awg.H2)
	l.set("h3", awg.H3)
	l.set("h4", awg.H4)
	l.set("i1", awg.I1)
	l.set("i2", awg.I2)
	l.set("i3", awg.I3)
	l.set("i4", awg.I4)
	l.set("i5", awg.I5)
	l.set("header_protection_key", awg.HeaderProtectionKey)
	l.set("content_padding_addition", string(awg.ContentPaddingAddition))
	l.set("rekey_after_time", string(awg.RekeyAfterTime))
	l.set("rekey_timeout", string(awg.RekeyTimeout))
	l.set("reject_after_time", string(awg.RejectAfterTime))
	l.set("keepalive_timeout", string(awg.KeepaliveTimeout))
	l.set("max_handshake_attempts", string(awg.MaxHandshakeAttempts))
	l.setBool("random_trailers", awg.RandomTrailers)
	l.setBool("disable_cookies", awg.DisableCookies)
}
