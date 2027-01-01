package ray2sing

import (
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/warpscan"
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// A warp:// link sets every option of the warp endpoint:
//
//	warp://<unique id>@<server|auto>:<port>?mode=auto&ifpm=dns-google&scanner=1#name
//
//   - mode: wg (or wireguard), awg, masque or auto; auto, the fastest tunnel that answers, when
//     it is missing or unknown.
//   - noise of WireGuard: ifp (count), ifps (size), ifpd (delay), ifpm (mode: quic, raw, or a
//     preset of warpscan.NoisePresets such as dns-google, quic, sip; dns and random name
//     dns-google and xray-random), ifpsni (SNI of QUIC noise), ifpp (packet templates, comma
//     separated), ifph (hex header), ifpnomodify; Xray's wnoise, wnoisecount, wpayloadsize and
//     wnoisedelay too. A preset is also the junk of AmneziaWG when the link has no AmneziaWG
//     fields.
//   - AmneziaWG: jc, jmin, jmax, s1-s4, h1-h4, i1-i5, and header_protection_key,
//     content_padding_addition, rekey_after_time, rekey_timeout, reject_after_time,
//     keepalive_timeout, max_handshake_attempts, random_trailers, disable_cookies, ip, id, ib.
//   - MASQUE: vhttp (h3, h2, auto), masque_sni (a name, or a comma separated list tried in
//     turn; "*.domain" for a random label each connect, "none" for no server name, "auto" for
//     the endpoint's), masque_sni_labels, opener (off, stun, quic-v2, auto), opener_wait,
//     opener_refresh, refused_retries (0 for none), data_check, masque_insecure, masque_ipv6,
//     udp_keepalive_period, udp_initial_packet_size, reconnect_delay, fragment,
//     fragment_fallback_delay, record_fragment, cipher_suites, curve_preferences, kernel_tx,
//     kernel_rx, ech (or ech_config, ech_config_list: a base64 ECHConfigList or its PEM, 1 to
//     fetch it by DNS, 0 off), ech_query_server_name (the domain to fetch it for, by default
//     cloudflare-ech.com).
//   - scanner: scanner and search_noise (both on unless set to 0 or false, and off behind a
//     detour), scan_ports, scan_cidrs, max_rtt, scan_timeout, scan_count, scan_concurrency,
//     scan_mode (stealth), port_order (random, given, alternate-first), probe_interval,
//     probe_jitter, scan_enough, scan_exclude (ip or ip:port, comma separated),
//     noise_presets; the search (see edgeSearchOptions): search_timeout, deep_concurrency,
//     block_bits_ipv4, block_bits_ipv6.
//   - behind a detour: nat64 (off, auto, only, or countries and /96 prefixes) for the WireGuard
//     peer and, in mode masque, the MASQUE peer (MASQUE in MASQUE); keepalive (seconds),
//     peer_outside_ranges (last, first).
//   - handshake_via: a region such as DE (Psiphon there), a socks5:// or http:// proxy, or
//     nat64[:countries or /96 prefixes] (a public NAT64 abroad) that the MASQUE tunnel's HTTP/3
//     handshake goes through before it moves to the direct line (see handshake_via.go); also on
//     masque:// links.
//   - mtu (1280), workers, udp_timeout, license, recreate.
//
// A server of auto, default, random, auto4 or auto6 leaves the choice to the endpoint. A
// port next to auto is the one the Hiddify app searches or dials. Durations
// are Go durations, or seconds.

var warpModes = map[string]string{"wg": "wg", "wireguard": "wg", "awg": "awg", "masque": "masque", "auto": "auto"}

func WarpSingbox(url string) (*T.Endpoint, error) {
	u, err := ParseUrl(url, 0)
	if err != nil {
		return nil, err
	}
	param := func(keys ...string) string { return getOneOfN(u.Params, "", keys...) }
	has := func(keys ...string) bool {
		for _, key := range keys {
			if _, ok := u.Params[normalizeStr(key)]; ok {
				return true
			}
		}
		return false
	}
	getInt := func(key string) int { return toInt(param(key)) }

	mode, ok := warpModes[strings.ToLower(param("mode"))]
	if !ok {
		mode = "auto"
	}
	server := u.Hostname
	switch strings.ToLower(server) {
	case "auto", "auto4", "auto6", "default", "random":
		server = ""
	}

	noise := getWireGuardNoise(u.Params, false)
	preset, isPreset := warpNoisePreset(param("ifpm"))
	if isPreset {
		explicit := noise.FakePacket
		noise = preset.WireGuard()
		if explicit.Count.To != 0 {
			noise.FakePacket.Count = explicit.Count
		}
		if explicit.Size.To != 0 {
			noise.FakePacket.Size = explicit.Size
		}
		if explicit.Delay.To != 0 {
			noise.FakePacket.Delay = explicit.Delay
		}
	}
	if has("ifpsni", "ifpp", "ifph", "ifpnomodify") {
		noise.FakePacket.Enabled = true
		noise.FakePacket.SNI = param("ifpsni")
		if packets := param("ifpp"); packets != "" {
			noise.FakePacket.Packets = append(noise.FakePacket.Packets, strings.Split(packets, ",")...)
		}
		if header := param("ifph"); header != "" {
			noise.FakePacket.Header, _ = hex.DecodeString(strings.TrimPrefix(strings.ToLower(header), "0x"))
		}
		noise.FakePacket.NoModify = toBool(param("ifpnomodify"), false)
	}

	awg := &T.AwgOptions{
		Jc: getInt("jc"), Jmin: getInt("jmin"), Jmax: getInt("jmax"),
		S1: getInt("s1"), S2: getInt("s2"), S3: getInt("s3"), S4: getInt("s4"),
		H1: param("h1"), H2: param("h2"), H3: param("h3"), H4: param("h4"),
		I1: param("i1"), I2: param("i2"), I3: param("i3"), I4: param("i4"), I5: param("i5"),

		HeaderProtectionKey:    param("header_protection_key"),
		ContentPaddingAddition: T.AwgRange(param("content_padding_addition")),
		RekeyAfterTime:         T.AwgRange(param("rekey_after_time")),
		RekeyTimeout:           T.AwgRange(param("rekey_timeout")),
		RejectAfterTime:        T.AwgRange(param("reject_after_time")),
		KeepaliveTimeout:       T.AwgRange(param("keepalive_timeout")),
		MaxHandshakeAttempts:   T.AwgRange(param("max_handshake_attempts")),
		RandomTrailers:         toBool(param("random_trailers"), false),
		DisableCookies:         toBool(param("disable_cookies"), false),
		IP:                     param("ip"),
		ID:                     param("id"),
		IB:                     param("ib"),
	}
	if !awg.IsAvailble() {
		awg = nil
		if isPreset {
			awg = preset.AWG(nil)
		}
	}

	// the core reads an ECH config only as PEM; getECHOptions wraps the link's base64
	ech := warpECHOptions(linkECHOptions(param("ech", "ech_config", "ech_config_list"), param("ech_query_server_name")))

	var masque *T.WARPMASQUEOptions
	if ech != nil || has("vhttp", "masque_sni", "masque_insecure", "masque_ipv6", "udp_keepalive_period", "udp_initial_packet_size", "reconnect_delay",
		"fragment", "fragment_fallback_delay", "record_fragment", "cipher_suites", "curve_preferences", "kernel_tx", "kernel_rx",
		"masque_sni_labels", "opener", "opener_wait", "opener_refresh", "refused_retries", "data_check", "handshake_via") {
		masque = &T.WARPMASQUEOptions{
			Enabled: true,
			TLS: T.MASQUEOutboundTLSOptions{
				Insecure:              toBool(param("masque_insecure"), false),
				CipherSuites:          splitList(param("cipher_suites")),
				Fragment:              toBool(param("fragment"), false),
				FragmentFallbackDelay: warpDuration(param("fragment_fallback_delay")),
				RecordFragment:        toBool(param("record_fragment"), false),
				KernelTx:              toBool(param("kernel_tx"), false),
				KernelRx:              toBool(param("kernel_rx"), false),
			},
			UseIPv6:              toBool(param("masque_ipv6"), false),
			UDPKeepalivePeriod:   warpDuration(param("udp_keepalive_period")),
			UDPInitialPacketSize: uint16(getInt("udp_initial_packet_size")),
			ReconnectDelay:       warpDuration(param("reconnect_delay")),
			VHTTP:                param("vhttp"),
		}
		masqueServerNames(masque, param("masque_sni"))
		masque.ServerNameLabels = splitList(param("masque_sni_labels"))
		switch opener := strings.ToLower(strings.TrimSpace(param("opener"))); opener {
		case "off", "stun", "quic-v2", "auto":
			masque.Opener = opener
		} // another value would fail the whole config: it is left out, as a bad scan_mode is
		masque.OpenerWait = warpDuration(param("opener_wait"))
		masque.OpenerRefresh = warpDuration(param("opener_refresh"))
		if retries := param("refused_retries"); retries != "" {
			// 0 in a link means none, where 0 in the options means the default
			if masque.RefusedRetries = toInt(retries); masque.RefusedRetries == 0 {
				masque.RefusedRetries = -1
			}
		}
		if check := param("data_check"); check != "" { // off is kept too: the core turns on what is not set
			masque.DataCheck = &T.MASQUEDataCheckOptions{Enabled: toBool(check, false)}
		}
		// WARP rejects ECH: the core falls back to the plain handshake once the endpoint refuses
		// the config list.
		masque.TLS.ECH = ech
		if curves := param("curve_preferences"); curves != "" {
			_ = json.Unmarshal(jsonStringList(curves), &masque.TLS.CurvePreferences)
		}
	}

	scanner := &T.WARPScannerOptions{
		Enabled:     toBool(param("scanner", "scan"), true),
		SearchNoise: toBool(param("search_noise", "noise_scan"), true),
		Count:       getInt("scan_count"),
		Concurrency: getInt("scan_concurrency"),
		MaxRTT:      warpDuration(param("max_rtt", "scan_max_rtt")),
		Timeout:     warpDuration(param("scan_timeout")),

		EdgeSearchOptions: edgeSearchOptions(param),

		Mode:          T.WARPScanMode(strings.ToLower(param("scan_mode"))),
		PortOrder:     T.WARPScanPortOrder(strings.ToLower(param("port_order", "scan_port_order"))),
		ProbeInterval: warpDuration(param("probe_interval", "scan_probe_interval")),
		ProbeJitter:   warpDuration(param("probe_jitter", "scan_probe_jitter")),
		Enough:        getInt("scan_enough"),
	}
	if scanner.Mode.Check() != nil {
		scanner.Mode = ""
	}
	if scanner.PortOrder.Check() != nil {
		scanner.PortOrder = ""
	}
	for _, address := range splitList(param("scan_exclude", "exclude_addresses")) {
		if _, _, err := T.WARPScanExclude(address).Parse(); err == nil {
			scanner.ExcludeAddresses = append(scanner.ExcludeAddresses, T.WARPScanExclude(address))
		}
	}
	for _, port := range splitList(param("scan_ports")) {
		if value := toInt(port); value > 0 && value < 65536 {
			scanner.Ports = append(scanner.Ports, uint16(value))
		}
	}
	if cidrs := param("scan_cidrs"); cidrs != "" {
		_ = json.Unmarshal(jsonStringList(cidrs), &scanner.CIDRs)
	}
	for _, name := range splitList(param("noise_presets")) {
		if preset, ok := warpNoisePreset(name); ok {
			scanner.NoisePresets = append(scanner.NoisePresets, preset.Name)
		}
	}

	options := &T.WARPEndpointOptions{
		ServerOptions: T.ServerOptions{
			Server:     server,
			ServerPort: u.Port,
		},
		UniqueIdentifier: u.Username,
		Noise:            noise,
		MTU:              uint32(toInt(getOneOfN(u.Params, "1280", "mtu"))),
		Mode:             mode,
		AWG:              awg,
		MASQUE:           masque,
		Scanner:          scanner,
		Workers:          getInt("workers"),
		UDPTimeout:       warpDuration(param("udp_timeout")),
		Profile: T.WARPProfile{
			License:  param("license"),
			Recreate: toBool(param("recreate"), false),
		},
		PeerOutsideRanges:           strings.ToLower(param("peer_outside_ranges")),
		NAT64:                       warpNAT64(param("nat64")),
		PersistentKeepaliveInterval: uint16(getInt("keepalive")),
	}
	options.FinalMask = wireGuardNoiseMask(u.Params) // the link's fm= takes its place
	out := T.Endpoint{
		Type:    C.TypeWARP,
		Tag:     u.Name,
		Options: options,
	}

	if out.Tag == "" {
		out.Tag = "WARP"
	}
	return &out, nil
}

// warpBehindDetour sets up a warp endpoint behind a detour (the outer WARP of WARP in WARP). The
// scanner is off: its probes would go through the detour, which does not reach Cloudflare's
// endpoints the way WARP does. The ports are not rotated either: through a detour, a port that
// gets no handshake says more about the detour than about the port.
func warpBehindDetour(endpoint *T.Endpoint) {
	options, ok := endpoint.Options.(*T.WARPEndpointOptions)
	if !ok || endpoint.Type != C.TypeWARP {
		return
	}
	if options.Scanner != nil {
		options.Scanner.Enabled = false
		options.Scanner.SearchNoise = false
	}
	rotatePorts := false
	options.RotatePorts = &rotatePorts
}

// disableMasqueScanner turns off the scanner of a MASQUE outbound behind a detour, as
// warpBehindDetour does.
func disableMasqueScanner(outbound *T.Outbound) {
	if options, ok := outbound.Options.(*T.MASQUEOutboundOptions); ok && options.Scanner != nil {
		options.Scanner.Enabled = false
	}
}

// warpECHQueryServerName is the domain whose ECH config a WARP tunnel fetches when the link gives
// neither a config nor a domain: WARP's own names publish none, so a fetch for the server name
// would fail and the tunnel would not start. The endpoint refuses this config too, and the core
// falls back to the plain handshake.
const warpECHQueryServerName = "cloudflare-ech.com"

// warpECHOptions is ech for a tunnel to WARP: one fetched by DNS asks for warpECHQueryServerName.
func warpECHOptions(ech *T.OutboundECHOptions) *T.OutboundECHOptions {
	if ech != nil && len(ech.Config) == 0 && ech.ConfigPath == "" && ech.QueryServerName == "" {
		ech.QueryServerName = warpECHQueryServerName
	}
	return ech
}

func warpNoisePreset(name string) (warpscan.NoisePreset, bool) {
	return warpscan.NoisePresetByName(name) // also by a short name: dns, random
}

func warpDuration(value string) badoption.Duration {
	if value == "" {
		return 0
	}
	if seconds, err := strconv.ParseFloat(value, 64); err == nil {
		return badoption.Duration(time.Duration(seconds * float64(time.Second)))
	}
	duration, _ := time.ParseDuration(value)
	return badoption.Duration(duration)
}

// masqueServerNames reads masque_sni: one name, or a comma separated list whose first name is
// server_name and the others server_names, searched in turn. "*.domain" gets a random label for
// each connect. "none" in the list is a handshake without a server name, tried first (the
// endpoint's server_name, which disable_sni keeps out of the ClientHello), the names after it;
// "auto" or empty leaves the endpoint's own.
func masqueServerNames(masque *T.WARPMASQUEOptions, value string) {
	var names []string
	for _, name := range splitList(value) {
		switch {
		case strings.EqualFold(name, "auto"):
		case strings.EqualFold(name, "none"):
			masque.TLS.DisableSNI = true
		default:
			names = append(names, name)
		}
	}
	if masque.TLS.DisableSNI {
		masque.ServerNames = names
		return
	}
	if len(names) > 0 {
		masque.ServerName = names[0]
		masque.ServerNames = names[1:]
	}
}

func splitList(value string) []string {
	var list []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			list = append(list, item)
		}
	}
	return list
}

func jsonStringList(value string) []byte {
	content, _ := json.Marshal(splitList(value))
	return content
}

// warpNAT64 reads nat64, Aether's --nat64: off (or empty), auto, only, or a comma separated list
// of countries (NL, GB, FI, US) and NAT64 /96 prefixes, used alone.
func warpNAT64(value string) *T.WARPNAT64Options {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "off", "0", "false":
		return nil
	case "auto", "only":
		return &T.WARPNAT64Options{Mode: strings.ToLower(strings.TrimSpace(value))}
	}
	options := &T.WARPNAT64Options{Mode: "only"}
	for _, item := range splitList(value) {
		if strings.Contains(item, ":") {
			options.Prefixes = append(options.Prefixes, item)
		} else {
			options.Countries = append(options.Countries, strings.ToUpper(item))
		}
	}
	return options
}

// writeWarpLink is the other half of WarpSingbox. An endpoint with the key of a MASQUE device is a masque:// link, see
// masqueAsWARP.
func writeWarpLink(out *T.Endpoint) (*shareLink, error) {
	options, err := optionsOf[T.WARPEndpointOptions](out.Options)
	if err != nil {
		return nil, err
	}
	if options.MASQUE != nil && options.MASQUE.Device != nil && options.Mode == "masque" {
		return masqueDeviceLink(out.Tag, options), nil
	}
	link := newShareLink("warp", out.Tag, options.ServerOptions)
	if link.host == "" {
		link.host = "auto"
	}
	link.user = options.UniqueIdentifier
	mode := options.Mode
	if mode == "" { // as the core
		switch {
		case options.MASQUE.IsEnabled():
			mode = "masque"
		case options.AWG.IsAvailble():
			mode = "awg"
		default:
			mode = "wg"
		}
	}
	link.set("mode", mode)
	awg := options.AWG
	if preset, ok := warpPresetOf(options); ok {
		link.set("ifpm", preset.Name)
		usual := preset.WireGuard().FakePacket
		if options.Noise.FakePacket.Count != usual.Count {
			link.set("ifp", rangeText(options.Noise.FakePacket.Count))
		}
		if options.Noise.FakePacket.Size != usual.Size {
			link.set("ifps", rangeText(options.Noise.FakePacket.Size))
		}
		if options.Noise.FakePacket.Delay != usual.Delay {
			link.set("ifpd", rangeText(options.Noise.FakePacket.Delay))
		}
		if awg != nil && reflect.DeepEqual(awg, preset.AWG(nil)) {
			awg = nil // comes with the preset
		}
	} else {
		noise := options.Noise.FakePacket
		link.setWireGuardNoise(noise)
		if noise.Enabled {
			link.set("ifpsni", noise.SNI)
			link.setList("ifpp", noise.Packets)
			link.set("ifph", hex.EncodeToString(noise.Header))
			link.setBool("ifpnomodify", noise.NoModify)
		}
	}
	if awg != nil {
		link.setAWG(*awg)
		link.set("ip", awg.IP)
		link.set("id", awg.ID)
		link.set("ib", awg.IB)
	}
	if options.MASQUE != nil {
		link.setWARPMasque(options.MASQUE)
	}
	link.setWARPScanner(options.Scanner)
	if options.MTU != 1280 { // the links' default
		mtu := options.MTU
		if mtu == 0 {
			mtu = defaultWireGuardMTU
		}
		link.setInt("mtu", int(mtu))
	}
	link.setInt("workers", options.Workers)
	link.setDuration("udp_timeout", options.UDPTimeout)
	link.set("license", options.Profile.License)
	link.setBool("recreate", options.Profile.Recreate)
	link.set("peer_outside_ranges", options.PeerOutsideRanges)
	link.set("nat64", warpNAT64Text(options.NAT64))
	link.setInt("keepalive", int(options.PersistentKeepaliveInterval))
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}

// warpPresetOf is the noise preset that the noise of options is, but for its count, size and delay.
func warpPresetOf(options *T.WARPEndpointOptions) (warpscan.NoisePreset, bool) {
	noise := options.Noise.FakePacket
	for _, preset := range warpscan.NoisePresets {
		usual := preset.WireGuard().FakePacket
		usual.Count, usual.Size, usual.Delay = noise.Count, noise.Size, noise.Delay
		if noise.Mode+strings.Join(noise.Packets, "") != "" && jsonLine(&usual) == jsonLine(&noise) {
			return preset, true
		}
	}
	return warpscan.NoisePreset{}, false
}

// setWARPMasque writes the MASQUE options of a warp:// link.
func (l *shareLink) setWARPMasque(masque *T.WARPMASQUEOptions) {
	l.add("vhttp", masque.VHTTP) // also when empty: a link without any of these has no MASQUE options
	names := masque.ServerNames
	if masque.ServerName != "" {
		names = append([]string{masque.ServerName}, names...)
	} else if masque.TLS.DisableSNI {
		names = append([]string{"none"}, names...)
	}
	l.setList("masque_sni", names)
	l.setList("masque_sni_labels", masque.ServerNameLabels)
	l.set("opener", masque.Opener)
	l.setDuration("opener_wait", masque.OpenerWait)
	l.setDuration("opener_refresh", masque.OpenerRefresh)
	if masque.RefusedRetries < 0 {
		l.set("refused_retries", "0")
	} else {
		l.setInt("refused_retries", masque.RefusedRetries)
	}
	if masque.DataCheck != nil {
		l.set("data_check", boolParam(masque.DataCheck.Enabled))
	}
	l.setBool("masque_insecure", masque.TLS.Insecure)
	l.setBool("masque_ipv6", masque.UseIPv6)
	l.setDuration("udp_keepalive_period", masque.UDPKeepalivePeriod)
	l.setInt("udp_initial_packet_size", int(masque.UDPInitialPacketSize))
	l.setDuration("reconnect_delay", masque.ReconnectDelay)
	l.setMasqueTLS(masque.TLS)
}

// setMasqueTLS writes the TLS options that warp:// and masque:// links have in common.
func (l *shareLink) setMasqueTLS(tls T.MASQUEOutboundTLSOptions) {
	l.setBool("fragment", tls.Fragment)
	l.setDuration("fragment_fallback_delay", tls.FragmentFallbackDelay)
	l.setBool("record_fragment", tls.RecordFragment)
	l.setList("cipher_suites", tls.CipherSuites)
	var curves []string
	if len(tls.CurvePreferences) > 0 {
		_ = json.Unmarshal([]byte(jsonLine([]T.CurvePreference(tls.CurvePreferences))), &curves)
	}
	l.setList("curve_preferences", curves)
	l.setBool("kernel_tx", tls.KernelTx)
	l.setBool("kernel_rx", tls.KernelRx)
	l.setECH(tls.ECH)
}

// setWARPScanner writes the scanner, which is on in a link that does not tell.
func (l *shareLink) setWARPScanner(scanner *T.WARPScannerOptions) {
	if scanner == nil {
		scanner = &T.WARPScannerOptions{}
	}
	if !scanner.Enabled {
		l.set("scanner", "0")
	}
	if !scanner.SearchNoise {
		l.set("search_noise", "0")
	}
	l.setInt("scan_count", scanner.Count)
	l.setInt("scan_concurrency", scanner.Concurrency)
	l.setDuration("max_rtt", scanner.MaxRTT)
	l.setDuration("scan_timeout", scanner.Timeout)
	l.setEdgeSearch(scanner.EdgeSearchOptions)
	l.set("scan_mode", string(scanner.Mode))
	l.set("port_order", string(scanner.PortOrder))
	l.setDuration("probe_interval", scanner.ProbeInterval)
	l.setDuration("probe_jitter", scanner.ProbeJitter)
	l.setInt("scan_enough", scanner.Enough)
	var ports, excluded []string
	for _, port := range scanner.Ports {
		ports = append(ports, strconv.Itoa(int(port)))
	}
	for _, address := range scanner.ExcludeAddresses {
		excluded = append(excluded, string(address))
	}
	l.setList("scan_ports", ports)
	l.setList("scan_exclude", excluded)
	l.setPrefixes("scan_cidrs", scanner.CIDRs)
	l.setList("noise_presets", scanner.NoisePresets)
}

// warpNAT64Text is the other half of warpNAT64.
func warpNAT64Text(options *T.WARPNAT64Options) string {
	if options == nil {
		return ""
	}
	if list := append(append([]string{}, options.Countries...), options.Prefixes...); len(list) > 0 {
		return strings.Join(list, ",")
	}
	return options.Mode
}
