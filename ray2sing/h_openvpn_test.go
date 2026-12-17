package ray2sing

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

const hOVPNProfile = `# a profile as servers hand it out
client
dev tun
proto udp
remote vpn.example.com 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
cipher AES-256-CBC
auth SHA256
comp-lzo
verb 3
key-direction 1
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIUQ0FfY2VydGlmaWNhdGVfZm9yX3Rlc3RzMAoGCCqGSM49
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
MIIBsTCCAVegAwIBAgIUQ2xpZW50X2NlcnRpZmljYXRlX2Zvcl90ZXN0czAKBggq
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgY2xpZW50X2tleQ==
-----END PRIVATE KEY-----
</key>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
6acef03f62675b4b1bbd03e53b187727
-----END OpenVPN Static key V1-----
</tls-auth>
<auth-user-pass>
alice
secret
</auth-user-pass>
`

func hOpenVPN(t *testing.T, endpoint *T.Endpoint) *T.OpenVPNClientEndpointOptions {
	t.Helper()
	require.Equal(t, C.TypeOpenVPNClient, endpoint.Type)
	opts, ok := endpoint.Options.(*T.OpenVPNClientEndpointOptions)
	require.True(t, ok)
	return opts
}

func TestOpenVPNProfile(t *testing.T) {
	options, err := Ray2SingboxOptions(context.Background(), hOVPNProfile, false)
	require.NoError(t, err)
	require.Len(t, options.Endpoints, 1)
	endpoint := options.Endpoints[0]
	require.Equal(t, "vpn.example.com § 0", endpoint.Tag, "named after its server")
	opts := hOpenVPN(t, &endpoint)

	require.Equal(t, "tls", opts.Mode)
	require.Equal(t, "vpn.example.com", opts.Server)
	require.EqualValues(t, 1194, opts.ServerPort)
	require.Equal(t, "udp", opts.Network)
	require.Equal(t, "SHA256", opts.Auth)
	require.Equal(t, "adaptive", opts.CompressionLZO)
	require.Empty(t, opts.Cipher, "cipher is not allowed in TLS mode")
	require.Equal(t, "AES-256-CBC", opts.DataCiphersFallback)
	require.Equal(t, []string{"AES-256-CBC"}, []string(opts.DataCiphers))
	require.Equal(t, "alice", opts.Username)
	require.Equal(t, "secret", opts.Password)

	require.NotNil(t, opts.TLS)
	require.Equal(t, "server", opts.TLS.RemoteCertificateTLS)
	require.Equal(t, "-----BEGIN CERTIFICATE-----", opts.TLS.Certificate[0], "the PEM lines as they are, not decoded")
	require.Len(t, opts.TLS.ClientCertificate, 3)
	require.Len(t, opts.TLS.ClientKey, 3)
	require.NotNil(t, opts.TLS.ControlWrap)
	require.Equal(t, "tls_auth", opts.TLS.ControlWrap.Type)
	require.Equal(t, "client", opts.TLS.ControlWrap.Direction, "key-direction 1")
	require.Len(t, opts.TLS.ControlWrap.Key, 3)

	out, err := Ray2Singbox(context.Background(), hOVPNProfile, false)
	require.NoError(t, err)
	require.Contains(t, string(out), `"type":"openvpn-client"`)
}

func TestOpenVPNLink(t *testing.T) {
	profile := strings.Replace(hOVPNProfile, "<auth-user-pass>\nalice\nsecret\n</auth-user-pass>\n", "", 1)
	profile = strings.Replace(profile, "<tls-auth>", "<tls-crypt>", 1)
	profile = strings.Replace(profile, "</tls-auth>", "</tls-crypt>", 1)
	profile = strings.Replace(profile, "proto udp\n", "proto tcp-client\n", 1)
	link := "ovpn://" + base64.StdEncoding.EncodeToString([]byte(profile)) + "?user=bob&pass=p%40ss#My%20VPN"

	options, err := Ray2SingboxOptions(context.Background(), link+"\nvless://id@example.org:443?security=tls#other", false)
	require.NoError(t, err)
	require.Len(t, options.Endpoints, 1, "the link beside other links")
	require.Len(t, options.Outbounds, 1)
	endpoint := options.Endpoints[0]
	require.True(t, strings.HasPrefix(endpoint.Tag, "My VPN § "), endpoint.Tag)
	opts := hOpenVPN(t, &endpoint)
	require.Equal(t, "tcp", opts.Network)
	require.Equal(t, "bob", opts.Username, "the credentials of the link, as the profile has none inline")
	require.Equal(t, "p@ss", opts.Password)
	require.Equal(t, "tls_crypt", opts.TLS.ControlWrap.Type)
	require.Empty(t, opts.TLS.ControlWrap.Direction, "tls-crypt has no direction")

	// the link's base64 may be URL-safe and unpadded
	link = "ovpn://" + base64.RawURLEncoding.EncodeToString([]byte(profile))
	endpoint2, err := OpenVPNSingbox(link)
	require.NoError(t, err)
	require.Equal(t, "vpn.example.com", endpoint2.Tag)
}

func TestOpenVPNRemotesAndStaticKey(t *testing.T) {
	profile := `client
dev tun
proto udp
port 1195
remote a.example.com
remote b.example.com 443 tcp
remote-random
cipher AES-256-CBC
secret [inline] 1
<secret>
-----BEGIN OpenVPN Static key V1-----
6acef03f62675b4b1bbd03e53b187727
-----END OpenVPN Static key V1-----
</secret>
`
	endpoint, err := ParseOVPN(profile, "", "", "")
	require.NoError(t, err)
	opts := hOpenVPN(t, endpoint)
	require.Empty(t, opts.Server)
	require.Len(t, opts.Servers, 2)
	require.Equal(t, "a.example.com", opts.Servers[0].Server)
	require.EqualValues(t, 1195, opts.Servers[0].ServerPort, "the profile's port")
	require.Equal(t, "udp", opts.Servers[0].Network, "the profile's proto")
	require.EqualValues(t, 443, opts.Servers[1].ServerPort)
	require.Equal(t, "tcp", opts.Servers[1].Network)
	require.True(t, opts.RemoteRandom)

	require.Equal(t, "static_key", opts.Mode)
	require.Equal(t, "AES-256-CBC", opts.Cipher, "cipher is the static key's")
	require.Equal(t, "client", opts.KeyDirection)
	require.Len(t, opts.StaticKey, 3)
	require.Nil(t, opts.TLS)
}

func TestOpenVPNRefusesWhatItCannotRun(t *testing.T) {
	_, err := ParseOVPN(strings.Replace(hOVPNProfile, "dev tun", "dev tap", 1), "", "", "")
	require.ErrorContains(t, err, "tap")

	_, err = ParseOVPN("client\ndev tun\nremote a.example.com\nca ca.crt\n", "", "", "")
	require.ErrorContains(t, err, "<ca>", "a certificate in a file beside it can not be read")

	_, err = ParseOVPN("client\ndev tun\n", "", "", "")
	require.ErrorContains(t, err, "remote")
}

func TestOpenVPNProfileDetection(t *testing.T) {
	require.True(t, isOpenVPNProfile(hOVPNProfile))
	require.False(t, isOpenVPNProfile("vless://id@remote.example.com:443#remote x"))
	require.False(t, isOpenVPNProfile("[Interface]\nPrivateKey = a2V5\n[Peer]\nEndpoint = 1.2.3.4:51820"))
	require.False(t, isOpenVPNProfile("remote 1.2.3.4"), "one line alone is not enough")
}

// Some profiles close an inline block on its last line, or open it on its first.
func TestOpenVPNInlineBlockTagsOnContentLines(t *testing.T) {
	profile := strings.NewReplacer(
		"-----END PRIVATE KEY-----\n</key>", "-----END PRIVATE KEY-----</key>",
		"<cert>\n-----BEGIN CERTIFICATE-----", "<cert>-----BEGIN CERTIFICATE-----",
	).Replace(hOVPNProfile)
	endpoint, err := ParseOVPN(profile, "", "", "")
	require.NoError(t, err)
	opts := hOpenVPN(t, endpoint)
	require.Len(t, opts.TLS.ClientCertificate, 3)
	require.Len(t, opts.TLS.ClientKey, 3)
	require.Equal(t, "-----END PRIVATE KEY-----", opts.TLS.ClientKey[2])
	require.Equal(t, "alice", opts.Username, "the blocks after it are still read")
	require.Len(t, opts.TLS.ControlWrap.Key, 3)
}

// A pinned server certificate stands for the certificate authority, as a directive or a block;
// the endpoint takes it in its canonical form.
func TestOpenVPNPeerFingerprint(t *testing.T) {
	const fingerprint = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"
	const canonical = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	withoutCA := "client\ndev tun\nremote vpn.example.com 1194\nauth-user-pass\n"

	endpoint, err := ParseOVPN(withoutCA+"peer-fingerprint "+fingerprint+"\n", "", "", "")
	require.NoError(t, err)
	opts := hOpenVPN(t, endpoint)
	require.Equal(t, []string{canonical}, []string(opts.TLS.PeerFingerprint))
	require.Empty(t, opts.TLS.Certificate)

	endpoint, err = ParseOVPN(withoutCA+"<peer-fingerprint>\n"+fingerprint+"\n"+strings.ToLower(fingerprint)+"\n</peer-fingerprint>\n", "", "", "")
	require.NoError(t, err)
	require.Equal(t, []string{canonical, canonical}, []string(hOpenVPN(t, endpoint).TLS.PeerFingerprint))

	_, err = ParseOVPN(withoutCA+"peer-fingerprint AB:CD\n", "", "", "")
	require.ErrorContains(t, err, "not a SHA-256 fingerprint")

	_, err = ParseOVPN(withoutCA, "", "", "")
	require.ErrorContains(t, err, "peer-fingerprint")
}

// A comment after the tag that opens an inline block is not the block's first line.
func TestOpenVPNCommentAfterInlineBlockTag(t *testing.T) {
	profile := strings.NewReplacer(
		"<auth-user-pass>\n", "<auth-user-pass> # the account\n",
		"<cert>\n", "<cert> ; the client's\n",
	).Replace(hOVPNProfile)
	endpoint, err := ParseOVPN(profile, "", "", "")
	require.NoError(t, err)
	opts := hOpenVPN(t, endpoint)
	require.Equal(t, "alice", opts.Username)
	require.Equal(t, "secret", opts.Password)
	require.Len(t, opts.TLS.ClientCertificate, 3)
}

// Spaces may pad the name in an inline block's end tag as in its start tag; the block still ends
// there, and the lines after it are read.
func TestOpenVPNPaddedInlineBlockEndTag(t *testing.T) {
	profile := strings.NewReplacer(
		"<ca>\n", "< ca >\n",
		"</ca>\n", "</ ca >\n",
		"</cert>\n", "</cert > # the client's\n",
	).Replace(hOVPNProfile)
	endpoint, err := ParseOVPN(profile, "", "", "")
	require.NoError(t, err)
	opts := hOpenVPN(t, endpoint)
	require.Len(t, opts.TLS.Certificate, 3)
	require.Len(t, opts.TLS.ClientCertificate, 3)
	require.Len(t, opts.TLS.ClientKey, 3)
	require.Equal(t, "alice", opts.Username, "the blocks after it are still read")
}

// A port that is not one (out of range, not a number) is not read as another port.
func TestOpenVPNPortOutOfRange(t *testing.T) {
	endpoint, err := ParseOVPN(strings.Replace(hOVPNProfile, "remote vpn.example.com 1194\n", "port 8443\nremote vpn.example.com 70000\n", 1), "", "", "")
	require.NoError(t, err)
	require.EqualValues(t, 8443, hOpenVPN(t, endpoint).ServerPort, "the profile's port")

	endpoint, err = ParseOVPN(strings.Replace(hOVPNProfile, "remote vpn.example.com 1194\n", "port 70000\nremote vpn.example.com\n", 1), "", "", "")
	require.NoError(t, err)
	require.EqualValues(t, 1194, hOpenVPN(t, endpoint).ServerPort, "the default port")
}

// A profile may give its servers in <connection> blocks, each with its own remote, proto and
// port (#2801); what a block does not set comes from the profile.
func TestOpenVPNConnectionBlocks(t *testing.T) {
	head, tail, _ := strings.Cut(hOVPNProfile, "remote vpn.example.com 1194\n")
	one := head + "<connection>\nremote one.example.com 1195 udp\nnobind\nconnect-retry 5 5\n</connection>\n" + tail
	options, err := Ray2SingboxOptions(context.Background(), one, false)
	require.NoError(t, err)
	require.Len(t, options.Endpoints, 1)
	opts := hOpenVPN(t, &options.Endpoints[0])
	require.Equal(t, "one.example.com", opts.Server)
	require.EqualValues(t, 1195, opts.ServerPort)
	require.Equal(t, "udp", opts.Network)
	require.Equal(t, "alice", opts.Username, "the blocks after it are still read")

	two := strings.Replace(head, "proto udp\n", "proto tcp\nport 8443\n", 1) +
		"<Connection>\nremote a.example.com\nproto udp\nport 1196\n</Connection>\n" +
		"<connection>\nremote b.example.com\n</connection>\n" + tail
	endpoint, err := ParseOVPN(two, "", "", "")
	require.NoError(t, err)
	opts = hOpenVPN(t, endpoint)
	require.Len(t, opts.Servers, 2)
	require.Equal(t, "a.example.com", opts.Servers[0].Server)
	require.EqualValues(t, 1196, opts.Servers[0].ServerPort, "the block's port")
	require.Equal(t, "udp", opts.Servers[0].Network, "the block's proto")
	require.Equal(t, "b.example.com", opts.Servers[1].Server)
	require.EqualValues(t, 8443, opts.Servers[1].ServerPort, "the profile's port")
	require.Equal(t, "tcp", opts.Servers[1].Network, "the profile's proto")
	require.Equal(t, "a.example.com", endpoint.Tag)

	// a comment after a tag, and a block that is not closed before the next one opens
	loose := head + "<connection> # first\nremote a.example.com 1195\n<connection>\nremote b.example.com 1196\n</connection> # last\n" + tail
	endpoint, err = ParseOVPN(loose, "", "", "")
	require.NoError(t, err)
	opts = hOpenVPN(t, endpoint)
	require.Len(t, opts.Servers, 2)
	require.Equal(t, "a.example.com", opts.Servers[0].Server)
	require.EqualValues(t, 1195, opts.Servers[0].ServerPort)
	require.Equal(t, "b.example.com", opts.Servers[1].Server)
	require.EqualValues(t, 1196, opts.Servers[1].ServerPort)
	require.Equal(t, "alice", opts.Username, "the blocks after it are still read")

	// spaces around the tag's name, as any other block's tag may have
	padded := head + "< connection >\nremote a.example.com 1195 tcp\n</ connection >\nport 8443\n<connection >\nremote b.example.com\n</connection>\n" + tail
	endpoint, err = ParseOVPN(padded, "", "", "")
	require.NoError(t, err)
	opts = hOpenVPN(t, endpoint)
	require.Len(t, opts.Servers, 2)
	require.Equal(t, "a.example.com", opts.Servers[0].Server)
	require.EqualValues(t, 1195, opts.Servers[0].ServerPort)
	require.Equal(t, "tcp", opts.Servers[0].Network)
	require.EqualValues(t, 8443, opts.Servers[1].ServerPort, "the port after the first block is the profile's")

	// a port and proto after a block are the defaults of the blocks below them, not of that one
	bare := strings.Replace(head, "proto udp\n", "", 1)
	late := bare + "<connection>\nremote a.example.com\n</connection>\nport 8443\nproto tcp\n<connection>\nremote b.example.com\n</connection>\n" + tail
	endpoint, err = ParseOVPN(late, "", "", "")
	require.NoError(t, err)
	opts = hOpenVPN(t, endpoint)
	require.Len(t, opts.Servers, 2)
	require.EqualValues(t, 1194, opts.Servers[0].ServerPort, "the default port, as the profile had set none yet")
	require.Equal(t, "udp", opts.Servers[0].Network, "the default proto, as the profile had set none yet")
	require.EqualValues(t, 8443, opts.Servers[1].ServerPort)
	require.Equal(t, "tcp", opts.Servers[1].Network)
}

// A profile that logs in with a username and password may still carry a <cert> without its
// <key> (#2801); the half pair can not authenticate anything and is not sent.
func TestOpenVPNCertificateWithoutKey(t *testing.T) {
	noKey := strings.Replace(hOVPNProfile, "<key>\n-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgY2xpZW50X2tleQ==\n-----END PRIVATE KEY-----\n</key>\n", "", 1)
	require.NotEqual(t, hOVPNProfile, noKey)
	// as reported: inline credentials only, no auth-user-pass directive
	inlineOnly := strings.Replace(noKey, "auth-user-pass\n", "client-cert-not-required\n", 1)
	for _, profile := range []string{noKey, inlineOnly} {
		endpoint, err := ParseOVPN(profile, "", "", "")
		require.NoError(t, err)
		opts := hOpenVPN(t, endpoint)
		require.Empty(t, opts.TLS.ClientCertificate)
		require.Empty(t, opts.TLS.ClientKey)
		require.NotEmpty(t, opts.TLS.Certificate)
		require.Equal(t, "alice", opts.Username)
	}

	// without a username and password the half pair stays, for the endpoint to refuse
	noAuth := strings.Replace(noKey, "auth-user-pass\n", "", 1)
	noAuth = strings.Replace(noAuth, "<auth-user-pass>\nalice\nsecret\n</auth-user-pass>\n", "", 1)
	endpoint, err := ParseOVPN(noAuth, "", "", "")
	require.NoError(t, err)
	opts := hOpenVPN(t, endpoint)
	require.Len(t, opts.TLS.ClientCertificate, 3)
	require.Empty(t, opts.TLS.ClientKey)

	// the key is in a file beside the profile: the certificate is no leftover, and stays too
	keyInFile := strings.Replace(noKey, "auth-user-pass\n", "auth-user-pass\nkey client.key\n", 1)
	endpoint, err = ParseOVPN(keyInFile, "", "", "")
	require.NoError(t, err)
	opts = hOpenVPN(t, endpoint)
	require.Len(t, opts.TLS.ClientCertificate, 3)
	require.Empty(t, opts.TLS.ClientKey)

	// so does a key that a token, a certificate store or the management interface holds
	for _, held := range []string{"pkcs11-id 'slot/id'", "cryptoapicert \"THUMB:f6 49 24 41\"", "management-external-key"} {
		endpoint, err = ParseOVPN(strings.Replace(noKey, "auth-user-pass\n", "auth-user-pass\n"+held+"\n", 1), "", "", "")
		require.NoError(t, err)
		require.Len(t, hOpenVPN(t, endpoint).TLS.ClientCertificate, 3, held)
	}

	// a key directive that only points at the inline block names no file, however it is spelled
	for _, inline := range []string{"key [inline]", "key [[INLINE]]"} {
		endpoint, err = ParseOVPN(strings.Replace(noKey, "auth-user-pass\n", "auth-user-pass\n"+inline+"\n", 1), "", "", "")
		require.NoError(t, err)
		require.Empty(t, hOpenVPN(t, endpoint).TLS.ClientCertificate, inline)
	}

	// a second copy of the certificate in a file does not make up for the missing key
	certInFile := strings.Replace(noKey, "auth-user-pass\n", "auth-user-pass\ncert client.crt\n", 1)
	endpoint, err = ParseOVPN(certInFile, "", "", "")
	require.NoError(t, err)
	require.Empty(t, hOpenVPN(t, endpoint).TLS.ClientCertificate)
}

// With <connection> blocks, OpenVPN connects to their servers only; a remote outside them is not used.
func TestOpenVPNConnectionBlocksOverrideRemote(t *testing.T) {
	profile := strings.Replace(hOVPNProfile, "auth-user-pass\n", "auth-user-pass\n<connection>\nremote a.example.com 1195\n</connection>\n", 1)
	endpoint, err := ParseOVPN(profile, "", "", "")
	require.NoError(t, err)
	opts := hOpenVPN(t, endpoint)
	require.Empty(t, opts.Servers)
	require.Equal(t, "a.example.com", opts.Server)
	require.EqualValues(t, 1195, opts.ServerPort)
}

// A certificate the management interface holds is not a leftover beside an inline key.
func TestOpenVPNManagementExternalCert(t *testing.T) {
	noCert := strings.Replace(hOVPNProfile, "<cert>\n-----BEGIN CERTIFICATE-----\nMIIBsTCCAVegAwIBAgIUQ2xpZW50X2NlcnRpZmljYXRlX2Zvcl90ZXN0czAKBggq\n-----END CERTIFICATE-----\n</cert>\n", "", 1)
	require.NotEqual(t, hOVPNProfile, noCert)
	endpoint, err := ParseOVPN(noCert, "", "", "")
	require.NoError(t, err)
	require.Empty(t, hOpenVPN(t, endpoint).TLS.ClientKey, "a key without its certificate is a leftover")

	endpoint, err = ParseOVPN(strings.Replace(noCert, "auth-user-pass\n", "auth-user-pass\nmanagement-external-cert macosx\n", 1), "", "", "")
	require.NoError(t, err)
	require.Len(t, hOpenVPN(t, endpoint).TLS.ClientKey, 3)
}

// An end tag after content that is not ASCII (or not UTF-8) still cuts the content where it starts.
func TestOpenVPNBlockEndAfterNonASCII(t *testing.T) {
	for _, password := range []string{"p\xe4\xe4\xe4ss", strings.Repeat("\xe4", 40), "İİİ"} {
		profile := strings.Replace(hOVPNProfile, "secret\n</auth-user-pass>\n", password+"</auth-user-pass>\n", 1)
		endpoint, err := ParseOVPN(profile, "", "", "")
		require.NoError(t, err)
		require.Equal(t, password, hOpenVPN(t, endpoint).Password)
	}
}

// A <ca> tag padded or in capitals is read, so it marks a profile that mentions a link as one too.
func TestOpenVPNProfileDetectionPaddedCA(t *testing.T) {
	profile := "# see https://example.com\n" + strings.Replace(strings.Replace(hOVPNProfile, "<ca>\n", "< CA >\n", 1), "remote-cert-tls server\n", "", 1)
	require.True(t, isOpenVPNProfile(profile))
}

// A <connection> block is one server: OpenVPN keeps the last remote of a block.
func TestOpenVPNConnectionBlockLastRemote(t *testing.T) {
	head, tail, _ := strings.Cut(hOVPNProfile, "remote vpn.example.com 1194\n")
	profile := head + "<connection>\nremote a.example.com 1195\nremote b.example.com 1196\n</connection>\n" + tail
	endpoint, err := ParseOVPN(profile, "", "", "")
	require.NoError(t, err)
	opts := hOpenVPN(t, endpoint)
	require.Empty(t, opts.Servers)
	require.Equal(t, "b.example.com", opts.Server)
	require.EqualValues(t, 1196, opts.ServerPort)
}

// A fragment a udp <connection> block sets does not reach a tcp block's server, which the
// endpoint would refuse; a fragment the profile sets for all of them is kept.
func TestOpenVPNConnectionBlockFragment(t *testing.T) {
	head, tail, _ := strings.Cut(hOVPNProfile, "remote vpn.example.com 1194\n")
	blocks := "<connection>\nremote a.example.com 1194 udp\nfragment 1300\n</connection>\n<connection>\nremote b.example.com 443 tcp\n</connection>\n"
	endpoint, err := ParseOVPN(head+blocks+tail, "", "", "")
	require.NoError(t, err)
	opts := hOpenVPN(t, endpoint)
	require.Len(t, opts.Servers, 2)
	require.Zero(t, opts.Fragment)

	udpOnly := "<connection>\nremote a.example.com 1194 udp\nfragment 1300\n</connection>\n"
	endpoint, err = ParseOVPN(head+udpOnly+tail, "", "", "")
	require.NoError(t, err)
	require.EqualValues(t, 1300, hOpenVPN(t, endpoint).Fragment)
}

func TestOpenVPNLowercaseNames(t *testing.T) {
	profile := strings.NewReplacer(
		"cipher AES-256-CBC", "cipher aes-128-cbc",
		"auth SHA256", "auth sha1",
	).Replace(hOVPNProfile)
	require.NotEqual(t, hOVPNProfile, profile)
	options, err := Ray2SingboxOptions(context.Background(), profile, false)
	require.NoError(t, err)
	opts := hOpenVPN(t, &options.Endpoints[0])
	require.Equal(t, "SHA1", opts.Auth)
	require.Equal(t, "AES-128-CBC", opts.DataCiphersFallback)
	require.Equal(t, []string{"AES-128-CBC"}, []string(opts.DataCiphers))
}
