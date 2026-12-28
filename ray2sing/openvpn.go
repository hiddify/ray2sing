package ray2sing

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// OpenVPN profiles: a .ovpn file as it is, or an ovpn:// link to one. The link is
//
//	ovpn://<the .ovpn file in base64>?user=<username>&pass=<password>#<name>
//
// user and pass are for a profile that asks for them (auth-user-pass) without carrying them
// inline. Both become an openvpn-client endpoint; the certificates and keys must be inline
// (<ca>, <cert>, <key>, <tls-auth>, <tls-crypt>, <tls-crypt-v2>, <secret>), as a link or a
// pasted file has no files beside it. A pinned server certificate (peer-fingerprint, a directive or
// a <peer-fingerprint> block) may stand for <ca>.

// ovpnDirective matches a line that only an OpenVPN profile has.
var ovpnDirective = regexp.MustCompile(`(?m)^[ \t]*(remote[ \t]+\S|<[ \t]*(?i:ca)[ \t]*>|<tls-crypt|<tls-auth|dev[ \t]+tun|dev[ \t]+tap|auth-user-pass\b|remote-cert-tls\b)`)

// ovpnCATag matches the tag that opens a <ca> block, its name padded or in any case as the
// parser reads it ("< ca >", "<CA>").
var ovpnCATag = regexp.MustCompile(`<[ \t]*(?i:ca)[ \t]*>`)

// isOpenVPNProfile reports whether text is a .ovpn file: a remote, and one more of its own lines.
func isOpenVPNProfile(text string) bool {
	if strings.Contains(text, "://") && !ovpnCATag.MatchString(text) {
		return false
	}
	matches := ovpnDirective.FindAllString(text, -1)
	hasRemote := false
	for _, m := range matches {
		if strings.HasPrefix(strings.TrimSpace(m), "remote") && !strings.HasPrefix(strings.TrimSpace(m), "remote-cert-tls") {
			hasRemote = true
		}
	}
	return hasRemote && len(matches) >= 2
}

// OpenVPNSingbox reads an ovpn:// link.
func OpenVPNSingbox(link string) (*T.Endpoint, error) {
	rest := strings.TrimPrefix(link, "ovpn://")
	name := ""
	if i := strings.Index(rest, "#"); i >= 0 {
		name, _ = url.PathUnescape(rest[i+1:])
		rest = rest[:i]
	}
	var query url.Values
	if i := strings.Index(rest, "?"); i >= 0 {
		query, _ = url.ParseQuery(rest[i+1:])
		rest = rest[:i]
	}
	payload, err := url.PathUnescape(rest)
	if err != nil {
		payload = rest
	}
	profile, err := decodeBase64FaultTolerant(strings.TrimSpace(payload))
	if err != nil {
		return nil, fmt.Errorf("ovpn link: the profile is not base64: %w", err)
	}
	username := query.Get("user")
	if username == "" {
		username = query.Get("username")
	}
	password := query.Get("pass")
	if password == "" {
		password = query.Get("password")
	}
	return ParseOVPN(string(profile), name, username, password)
}

// ParseOVPN reads a .ovpn profile into an openvpn-client endpoint, named name, or else after its
// first server; username and password are used when the profile has none inline.
func ParseOVPN(profile, name, username, password string) (*T.Endpoint, error) {
	opts := &T.OpenVPNClientEndpointOptions{}
	tls := &T.OpenVPNOutboundTLSOptions{}
	blocks := map[string][]string{}
	var (
		remotes       []T.OpenVPNRemoteOptions
		port          uint16 = 1194
		proto         string
		tlsAuthDir    string
		secretDir     string
		keyDirection  string
		cipher        string
		authUserPass  bool
		inBlock       string
		blockLines    []string
		hasSecret     bool
		controlWrap   string
		hasDataCipher bool
		fingerprints  []string
		// connection is the <connection> block being read, nil outside one
		connection *ovpnConnection
		// blockRemotes are the servers of the <connection> blocks read so far
		blockRemotes []T.OpenVPNRemoteOptions
		// certFile, keyFile: the client's certificate or key is in a file beside the profile
		certFile, keyFile bool
		// blockFragment, profileFragment: a fragment set inside a <connection> block, or outside one
		blockFragment, profileFragment bool
	)
	// blockLine adds a line to the open inline block, closing it at its end tag, which some
	// profiles put right after the content ("-----END PRIVATE KEY-----</key>").
	blockLine := func(line string) {
		content, closed := line, false
		if i := ovpnBlockEnd(line, inBlock); i >= 0 {
			content, closed = strings.TrimSpace(line[:i]), true
		}
		if content != "" {
			blockLines = append(blockLines, content)
		}
		if closed {
			blocks[inBlock] = blockLines
			inBlock, blockLines = "", nil
		}
	}
	for _, rawLine := range strings.Split(strings.ReplaceAll(profile, "\r", ""), "\n") {
		line := strings.TrimSpace(strings.TrimPrefix(rawLine, "\ufeff"))
		if inBlock != "" {
			blockLine(line)
			continue
		}
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		// a <connection> block holds directives, not data: servers with their own remote,
		// proto and port, the rest falling back to the profile's as set above the block (a
		// proto or port after a block is not that block's default, as in OpenVPN)
		if opened, closed := ovpnConnectionTag(line); opened {
			if connection != nil {
				// the block before it was never closed: keep its servers
				blockRemotes = append(blockRemotes, connection.remotes(port, proto)...)
			}
			connection = &ovpnConnection{}
			continue
		} else if closed && connection != nil {
			blockRemotes = append(blockRemotes, connection.remotes(port, proto)...)
			connection = nil
			continue
		}
		if strings.HasPrefix(line, "<") && !strings.HasPrefix(line, "</") {
			if end := strings.Index(line, ">"); end > 1 {
				// an inline block; its content may start on the same line ("<key>-----BEGIN...")
				inBlock = strings.ToLower(strings.TrimSpace(line[1:end]))
				content := strings.TrimSpace(line[end+1:])
				if content != "" && (content[0] == '#' || content[0] == ';') {
					// a comment after the tag, not the block's first line
					content = ""
				}
				blockLine(content)
				continue
			}
		}
		args := ovpnFields(line)
		directive := strings.ToLower(strings.TrimPrefix(args[0], "--"))
		args = args[1:]
		arg := func(i int) string {
			if i < len(args) {
				return args[i]
			}
			return ""
		}
		switch directive {
		case "remote":
			remote := T.OpenVPNRemoteOptions{}
			remote.Server = arg(0)
			remote.ServerPort = ovpnPort(arg(1))
			remote.Network = ovpnNetwork(arg(2))
			if connection != nil {
				// a block is one server: as in OpenVPN, its last remote is the one used
				connection.remote = []T.OpenVPNRemoteOptions{remote}
			} else {
				remotes = append(remotes, remote)
			}
		case "port", "rport":
			if p := ovpnPort(arg(0)); p != 0 {
				if connection != nil {
					connection.port = p
				} else {
					port = p
				}
			}
		case "proto":
			if connection != nil {
				connection.proto = ovpnNetwork(arg(0))
			} else {
				proto = ovpnNetwork(arg(0))
			}
		case "remote-random":
			opts.RemoteRandom = true
		case "dev":
			if strings.HasPrefix(arg(0), "tap") {
				return nil, fmt.Errorf("ovpn: a tap device (layer 2) is not supported, only tun")
			}
		case "dev-type":
			if arg(0) == "tap" {
				return nil, fmt.Errorf("ovpn: a tap device (layer 2) is not supported, only tun")
			}
		case "topology":
			opts.Topology = arg(0)
		case "cipher":
			cipher = strings.ToUpper(arg(0)) // OpenVPN ignores case, the core wants canonical names
		case "data-ciphers", "ncp-ciphers":
			hasDataCipher = true
			for _, c := range strings.Split(arg(0), ":") {
				if c = strings.TrimSpace(c); c != "" {
					opts.DataCiphers = append(opts.DataCiphers, strings.ToUpper(c))
				}
			}
		case "data-ciphers-fallback":
			opts.DataCiphersFallback = strings.ToUpper(arg(0))
		case "auth":
			opts.Auth = strings.ToUpper(arg(0))
		case "tls-auth": // tls-auth [file] [direction]
			controlWrap = "tls_auth"
			tlsAuthDir = ovpnLastDirection(args)
		case "tls-crypt":
			controlWrap = "tls_crypt"
		case "tls-crypt-v2":
			controlWrap = "tls_crypt_v2"
		case "key-direction":
			keyDirection = arg(0)
		case "secret": // secret [file] [direction]
			hasSecret = true
			secretDir = ovpnLastDirection(args)
		case "cert", "key", "pkcs12", "cryptoapicert", "pkcs11-id", "management-external-key", "management-external-cert":
			// in a file beside the profile, a token, a certificate store or the management
			// interface, none of which is read; the half is not a leftover then
			keyOnly := directive == "key" || directive == "management-external-key"
			certOnly := directive == "cert" || directive == "management-external-cert"
			if strings.HasPrefix(directive, "management-external-") || (arg(0) != "" && !ovpnInlineTag(arg(0))) {
				certFile = certFile || !keyOnly
				keyFile = keyFile || !certOnly
			}
		case "remote-cert-tls":
			tls.RemoteCertificateTLS = arg(0)
		case "ns-cert-type":
			tls.NSCertificateType = arg(0)
		case "verify-x509-name":
			tls.ServerName = arg(0)
			switch arg(1) {
			case "name", "name-prefix", "subject":
				tls.ServerNameType = arg(1)
			}
		case "tls-version-min":
			tls.VersionMin = arg(0)
		case "tls-version-max":
			tls.VersionMax = arg(0)
		case "tls-cert-profile":
			tls.CertificateProfile = arg(0)
		case "comp-lzo":
			switch arg(0) {
			case "", "adaptive":
				opts.CompressionLZO = "adaptive"
			default:
				opts.CompressionLZO = arg(0)
			}
		case "compress":
			if arg(0) == "" {
				opts.Compression = "stub"
			} else {
				opts.Compression = arg(0)
			}
		case "allow-compression":
			opts.AllowCompression = arg(0)
		case "tun-mtu":
			if v, err := strconv.Atoi(arg(0)); err == nil {
				opts.MTU = uint32(v)
			}
		case "mssfix":
			if arg(0) == "0" {
				opts.MSSFixDisabled = true
			} else if v, err := strconv.Atoi(arg(0)); err == nil {
				opts.MSSFix = uint32(v)
			}
		case "fragment":
			if v, err := strconv.Atoi(arg(0)); err == nil {
				opts.Fragment = uint32(v)
				if connection != nil {
					blockFragment = true
				} else {
					profileFragment = true
				}
			}
		case "ping":
			opts.PingInterval = ovpnSeconds(arg(0))
		case "ping-restart":
			opts.PingRestart = ovpnSeconds(arg(0))
		case "keepalive":
			opts.PingInterval = ovpnSeconds(arg(0))
			opts.PingRestart = ovpnSeconds(arg(1))
		case "reneg-sec":
			if arg(0) == "0" {
				opts.RenegotiateDisabled = true
			} else {
				opts.RenegotiateInterval = ovpnSeconds(arg(0))
			}
		case "hand-window":
			opts.HandshakeWindow = ovpnSeconds(arg(0))
		case "route-nopull":
			opts.RouteNoPull = true
		case "redirect-gateway":
			opts.RedirectGateway = true
			opts.RedirectGatewayFlags = append(opts.RedirectGatewayFlags, args...)
		case "block-ipv6":
			opts.BlockIPv6 = true
		case "pull-filter":
			if len(args) >= 2 {
				opts.PullFilters = append(opts.PullFilters, T.OpenVPNPullFilterOptions{Action: arg(0), Text: arg(1)})
			}
		case "explicit-exit-notify":
			n := 1
			if v, err := strconv.Atoi(arg(0)); err == nil {
				n = v
			}
			opts.ExplicitExitNotify = uint32(n)
		case "auth-user-pass":
			authUserPass = true
		case "peer-fingerprint": // peer-fingerprint AB:CD:..., or several in a <peer-fingerprint> block
			if arg(0) != "" {
				fingerprints = append(fingerprints, arg(0))
			}
		case "auth-retry":
			opts.AuthRetry = arg(0)
		case "static-challenge":
			opts.StaticChallenge = arg(0)
			opts.StaticChallengeEcho = arg(1) == "1"
		}
	}

	if inBlock != "" {
		// a block the file never closes: keep what it has
		blocks[inBlock] = blockLines
	}
	if connection != nil {
		// a <connection> the file never closes: keep its servers
		blockRemotes = append(blockRemotes, connection.remotes(port, proto)...)
	}
	if len(blockRemotes) > 0 {
		// as in OpenVPN, the <connection> blocks are then the servers; a remote outside them
		// is not used
		remotes = blockRemotes
	}
	if len(remotes) == 0 {
		return nil, fmt.Errorf("ovpn: no remote server")
	}
	for i := range remotes {
		if remotes[i].ServerPort == 0 {
			remotes[i].ServerPort = port
		}
		if remotes[i].Network == "" {
			remotes[i].Network = proto
		}
		if blockFragment && !profileFragment && strings.HasPrefix(remotes[i].Network, "tcp") {
			// fragment is udp only, and a <connection> block sets it for its own server; the
			// endpoint has one for all of them, so a udp block's fragment must not reach a tcp
			// server, which the endpoint refuses
			opts.Fragment = 0
		}
	}
	if len(remotes) == 1 {
		opts.Server, opts.ServerPort, opts.Network = remotes[0].Server, remotes[0].ServerPort, remotes[0].Network
	} else {
		opts.Servers = remotes
		opts.Network = proto
	}

	// the credentials: inline, else those given beside the profile
	if lines := blocks["auth-user-pass"]; len(lines) > 0 {
		opts.Username = lines[0]
		if len(lines) > 1 {
			opts.Password = lines[1]
		}
	}
	if opts.Username == "" && authUserPass {
		opts.Username, opts.Password = username, password
	}

	if hasSecret || len(blocks["secret"]) > 0 {
		// a static key, no TLS
		opts.Mode = "static_key"
		opts.StaticKey = blocks["secret"]
		opts.KeyDirection = ovpnDirection(firstNonEmpty(secretDir, keyDirection))
		opts.Cipher = cipher
	} else {
		opts.Mode = "tls"
		if cipher != "" && opts.DataCiphersFallback == "" {
			// in TLS mode, cipher is what a server that does not negotiate uses
			opts.DataCiphersFallback = cipher
			if !hasDataCipher {
				opts.DataCiphers = append(opts.DataCiphers, cipher)
			}
		}
		tls.Certificate = blocks["ca"]
		tls.ClientCertificate = blocks["cert"]
		tls.ClientKey = blocks["key"]
		for _, fingerprint := range append(fingerprints, blocks["peer-fingerprint"]...) {
			canonical, err := ovpnFingerprint(fingerprint)
			if err != nil {
				return nil, err
			}
			tls.PeerFingerprint = append(tls.PeerFingerprint, canonical)
		}
		// a pinned server certificate (peer-fingerprint) stands for the certificate authority, as in OpenVPN 2.6
		if len(tls.Certificate) == 0 && len(tls.PeerFingerprint) == 0 {
			return nil, fmt.Errorf("ovpn: no inline <ca> certificate or peer-fingerprint")
		}
		// otherHalfInFile: the half that is not inline is named as a file beside the profile
		otherHalfInFile := keyFile
		if len(tls.ClientCertificate) == 0 {
			otherHalfInFile = certFile
		}
		if (len(tls.ClientCertificate) > 0) != (len(tls.ClientKey) > 0) && (authUserPass || len(blocks["auth-user-pass"]) > 0) && !otherHalfInFile {
			// a certificate without its private key (or a key without its certificate) can not
			// authenticate the client; a profile that logs in with a username and password
			// carries one only as a leftover, so neither is sent. Without auth-user-pass, or
			// when the other half is in a file that is not here, the half pair is kept and
			// the endpoint refuses it with its own error.
			tls.ClientCertificate, tls.ClientKey = nil, nil
		}
		for _, wrap := range []struct{ kind, block string }{{"tls_crypt_v2", "tls-crypt-v2"}, {"tls_crypt", "tls-crypt"}, {"tls_auth", "tls-auth"}} {
			if key := blocks[wrap.block]; len(key) > 0 && (controlWrap == "" || controlWrap == wrap.kind) {
				control := &T.OpenVPNControlWrapOptions{Type: wrap.kind, Key: key}
				if wrap.kind == "tls_auth" {
					control.Direction = ovpnDirection(firstNonEmpty(tlsAuthDir, keyDirection))
				}
				tls.ControlWrap = control
				break
			}
		}
		opts.TLS = tls
	}

	if name == "" {
		name = remotes[0].Server
	}
	return &T.Endpoint{Type: C.TypeOpenVPNClient, Tag: name, Options: opts}, nil
}

// ovpnConnectionTag reports whether line opens or closes a <connection> block; a comment may
// follow the tag, and spaces may pad its name ("<connection >"), as in any other block's tag.
func ovpnConnectionTag(line string) (opened, closed bool) {
	tag := strings.ToLower(line)
	if i := strings.IndexAny(tag, "#;"); i >= 0 {
		tag = strings.TrimSpace(tag[:i])
	}
	if !strings.HasPrefix(tag, "<") || !strings.HasSuffix(tag, ">") {
		return false, false
	}
	name := strings.TrimSpace(tag[1 : len(tag)-1])
	if rest, isEnd := strings.CutPrefix(name, "/"); isEnd {
		return false, strings.TrimSpace(rest) == "connection"
	}
	return name == "connection", false
}

// ovpnBlockEnd is where the end tag of the inline block name starts in line, -1 when line has
// none; spaces may pad the tag's name ("</ ca >"), as in the tag that opens the block. It
// compares without lowering line, whose byte offsets lowering may shift (non-ASCII, invalid UTF-8).
func ovpnBlockEnd(line, name string) int {
	// from ">" to ">", each with the last "</" before it, as a name has neither: a line full of "</" is read once
	for from := 0; ; {
		length := strings.IndexByte(line[from:], '>')
		if length < 0 {
			return -1
		}
		end := from + length
		if tag := strings.LastIndex(line[from:end], "</"); tag >= 0 && strings.EqualFold(strings.TrimSpace(line[from+tag+2:end]), name) {
			return from + tag
		}
		from = end + 1
	}
}

// ovpnInlineTag reports whether a file argument stands for an inline block: [inline], or
// [[INLINE]] as OpenVPN itself writes it.
func ovpnInlineTag(value string) bool {
	return strings.EqualFold(strings.Trim(value, "[]"), "inline")
}

// ovpnConnection is a <connection> block: its servers, and the proto and port they default to.
type ovpnConnection struct {
	remote []T.OpenVPNRemoteOptions
	port   uint16
	proto  string
}

// remotes are the block's servers, each with the block's port and proto where it names none;
// what the block does not set either is the profile's as it stands where the block is read
// (port and proto, udp when the profile has set none yet): OpenVPN copies the defaults into a
// block when it reads it, so a port or proto after the block does not reach back into it.
func (c *ovpnConnection) remotes(port uint16, proto string) []T.OpenVPNRemoteOptions {
	if c.port != 0 {
		port = c.port
	}
	if c.proto != "" {
		proto = c.proto
	}
	if proto == "" {
		proto = "udp"
	}
	for i := range c.remote {
		if c.remote[i].ServerPort == 0 {
			c.remote[i].ServerPort = port
		}
		if c.remote[i].Network == "" {
			c.remote[i].Network = proto
		}
	}
	return c.remote
}

// ovpnFields splits a directive into its words, a quoted one whole.
func ovpnFields(line string) []string {
	var fields []string
	var current strings.Builder
	quoted, has := false, false
	for _, r := range line {
		switch {
		case r == '"':
			quoted, has = !quoted, true
		case (r == ' ' || r == '\t') && !quoted:
			if has {
				fields = append(fields, current.String())
				current.Reset()
				has = false
			}
		default:
			current.WriteRune(r)
			has = true
		}
	}
	if has {
		fields = append(fields, current.String())
	}
	return fields
}

// ovpnPort is a port as a directive gives it, 0 when it is not one (not a number, or out of
// range), which leaves the port to the next default.
func ovpnPort(value string) uint16 {
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(port)
}

// ovpnNetwork is the endpoint's network for a proto: udp, tcp (tcp-client), udp4, tcp6...
func ovpnNetwork(proto string) string {
	proto = strings.TrimSuffix(strings.ToLower(proto), "-client")
	switch proto {
	case "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6":
		return proto
	}
	return ""
}

// ovpnLastDirection is the direction a directive ends with ("tls-auth ta.key 1"), if any.
func ovpnLastDirection(args []string) string {
	if n := len(args); n > 0 && (args[n-1] == "0" || args[n-1] == "1") {
		return args[n-1]
	}
	return ""
}

// ovpnDirection is the endpoint's key direction for OpenVPN's: 0 the server's, 1 the client's.
func ovpnDirection(direction string) string {
	switch direction {
	case "0":
		return "server"
	case "1":
		return "client"
	}
	return ""
}

func ovpnSeconds(value string) badoption.Duration {
	seconds, err := strconv.Atoi(value)
	if err != nil {
		return 0
	}
	return badoption.Duration(time.Duration(seconds) * time.Second)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// ovpnFingerprint is a peer-fingerprint (the SHA-256 of a certificate, "AB:CD:...") in the
// canonical form of the endpoint: 64 lowercase hex digits.
func ovpnFingerprint(fingerprint string) (string, error) {
	canonical := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fingerprint), ":", ""))
	if len(canonical) != 64 || strings.Trim(canonical, "0123456789abcdef") != "" {
		return "", fmt.Errorf("ovpn: peer-fingerprint %q is not a SHA-256 fingerprint", fingerprint)
	}
	return canonical, nil
}
