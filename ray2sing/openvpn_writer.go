package ray2sing

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// writeOpenVPNLink is the other half of OpenVPNSingbox: the endpoint as a .ovpn file in base64, with its login in it.
func writeOpenVPNLink(out *T.Endpoint) (*shareLink, error) {
	options, err := optionsOf[T.OpenVPNClientEndpointOptions](out.Options)
	if err != nil {
		return nil, err
	}
	profile, err := writeOVPN(options)
	if err != nil {
		return nil, err
	}
	link := &shareLink{scheme: "ovpn", name: out.Tag, body: base64.RawURLEncoding.EncodeToString([]byte(profile))}
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}

// writeOVPN is the other half of ParseOVPN.
func writeOVPN(options *T.OpenVPNClientEndpointOptions) (string, error) {
	var out strings.Builder
	var failed error
	line := func(words ...string) {
		for i, word := range words {
			if strings.ContainsAny(word, "\"\r\n") {
				failed = fmt.Errorf("%s has a character that a .ovpn file can not have", words[0])
				return
			}
			if i > 0 && (word == "" || strings.ContainsAny(word, " \t#;")) {
				words[i] = `"` + word + `"`
			}
		}
		out.WriteString(strings.Join(words, " ") + "\n")
	}
	set := func(directive, value string) {
		if value != "" {
			line(directive, value)
		}
	}
	flag := func(directive string, on bool) {
		if on {
			line(directive)
		}
	}
	number := func(directive string, value uint32) {
		if value != 0 {
			line(directive, strconv.Itoa(int(value)))
		}
	}
	seconds := func(directive string, value badoption.Duration) {
		if value != 0 {
			line(directive, strconv.Itoa(int(value.Build().Seconds())))
		}
	}
	block := func(name string, lines []string) {
		if strings.ContainsAny(strings.Join(lines, ""), "<>") { // it would end the block, and what follows be directives
			failed = fmt.Errorf("%s has a character that a .ovpn file can not have", name)
			return
		}
		if len(lines) > 0 {
			out.WriteString("<" + name + ">\n" + strings.TrimSpace(strings.Join(lines, "\n")) + "\n</" + name + ">\n")
		}
	}

	line("client")
	line("dev", "tun")
	set("proto", options.Network)
	remotes := options.Servers
	if len(remotes) == 0 {
		remotes = []T.OpenVPNRemoteOptions{{ServerOptions: options.ServerOptions, Network: options.Network}}
	}
	for _, remote := range remotes {
		words := []string{"remote", remote.Server}
		if remote.ServerPort != 0 {
			words = append(words, strconv.Itoa(int(remote.ServerPort)))
			if remote.Network != "" {
				words = append(words, remote.Network)
			}
		}
		line(words...)
	}
	flag("remote-random", options.RemoteRandom)
	set("topology", options.Topology)
	if options.Username != "" {
		line("auth-user-pass")
		block("auth-user-pass", []string{options.Username, options.Password})
	}
	set("auth-retry", options.AuthRetry)
	if options.StaticChallenge != "" {
		line("static-challenge", options.StaticChallenge, boolParam(options.StaticChallengeEcho))
	}
	set("cipher", options.Cipher)
	if len(options.DataCiphers) > 0 {
		line("data-ciphers", strings.Join(options.DataCiphers, ":"))
	}
	set("data-ciphers-fallback", options.DataCiphersFallback)
	set("auth", options.Auth)
	set("compress", options.Compression)
	set("comp-lzo", options.CompressionLZO)
	set("allow-compression", options.AllowCompression)
	number("tun-mtu", options.MTU)
	if options.MSSFixDisabled {
		line("mssfix", "0")
	} else {
		number("mssfix", options.MSSFix)
	}
	number("fragment", options.Fragment)
	seconds("ping", options.PingInterval)
	seconds("ping-restart", options.PingRestart)
	if options.RenegotiateDisabled {
		line("reneg-sec", "0")
	} else {
		seconds("reneg-sec", options.RenegotiateInterval)
	}
	seconds("hand-window", options.HandshakeWindow)
	flag("route-nopull", options.RouteNoPull)
	if options.RedirectGateway {
		line(append([]string{"redirect-gateway"}, options.RedirectGatewayFlags...)...)
	}
	flag("block-ipv6", options.BlockIPv6)
	for _, filter := range options.PullFilters {
		line("pull-filter", filter.Action, filter.Text)
	}
	number("explicit-exit-notify", options.ExplicitExitNotify)

	direction := map[string]string{"server": "0", "client": "1"}
	if options.Mode == "static_key" {
		if direction[options.KeyDirection] != "" {
			line("key-direction", direction[options.KeyDirection])
		}
		block("secret", options.StaticKey)
		return out.String(), failed
	}
	if tls := options.TLS; tls != nil {
		if tls.ServerName != "" {
			words := []string{"verify-x509-name", tls.ServerName}
			if tls.ServerNameType != "" {
				words = append(words, tls.ServerNameType)
			}
			line(words...)
		}
		set("remote-cert-tls", tls.RemoteCertificateTLS)
		set("ns-cert-type", tls.NSCertificateType)
		set("tls-version-min", tls.VersionMin)
		set("tls-version-max", tls.VersionMax)
		set("tls-cert-profile", tls.CertificateProfile)
		for _, fingerprint := range tls.PeerFingerprint {
			line("peer-fingerprint", fingerprint)
		}
		block("ca", tls.Certificate)
		block("cert", tls.ClientCertificate)
		block("key", tls.ClientKey)
		if wrap := tls.ControlWrap; wrap != nil {
			if direction[wrap.Direction] != "" {
				line("key-direction", direction[wrap.Direction])
			}
			block(strings.ReplaceAll(wrap.Type, "_", "-"), wrap.Key)
		}
	}
	return out.String(), failed
}
