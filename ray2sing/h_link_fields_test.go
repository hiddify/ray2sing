package ray2sing

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	T "github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// The base64 of a password with ".", "?" or "|" was not decoded: the proxy got method none and sent
// its traffic to the server unencrypted.
func TestH_ShadowsocksUser(t *testing.T) {
	const key2022 = "q7D74AV8BFV4QI75ejU/gMubXDxz12G+/Sj7EIrLvBw=:/mIN2/oJYG0IlvFbP5PK9VhFryS89tf1D+q8IDus04U="
	urlB64 := func(text string) string { return base64.URLEncoding.EncodeToString([]byte(text)) }
	for user, want := range map[string][2]string{
		b64("aes-256-gcm:my.pass|word"):                          {"aes-256-gcm", "my.pass|word"},
		b64("aes-256-gcm:a>>>b???c"):                             {"aes-256-gcm", "a>>>b???c"},
		urlB64("aes-256-gcm:a>>>b???c"):                          {"aes-256-gcm", "a>>>b???c"},
		strings.TrimRight(urlB64("aes-256-gcm:a>>>b???c1"), "="): {"aes-256-gcm", "a>>>b???c1"},
		strings.TrimRight(b64("aes-256-gcm:p.1"), "="):           {"aes-256-gcm", "p.1"},
		strings.ReplaceAll(b64("aes-256-gcm:p.12"), "=", "%3D"):  {"aes-256-gcm", "p.12"},
		b64("aes-256-gcm:رمز:با دو نقطه"):                        {"aes-256-gcm", "رمز:با دو نقطه"},
		b64("chacha20-ietf-poly1305:plain"):                      {"chacha20-ietf-poly1305", "plain"},
		"aes-256-gcm:my%2Epass%7Cword%3A1":                       {"aes-256-gcm", "my.pass|word:1"},
		"aes-256-gcm%3Apass":                                     {"aes-256-gcm", "pass"},
		b64("2022-blake3-aes-256-gcm:" + key2022):                {"2022-blake3-aes-256-gcm", key2022},
		"2022-blake3-aes-256-gcm:" + strings.NewReplacer("/", "%2F", "+", "%2B", "=", "%3D").Replace(key2022): {"2022-blake3-aes-256-gcm", key2022},
		b64("none:"):      {"none", ""},
		b64("none"):       {"none", ""},
		b64("plain:a.b"):  {"none", "a.b"},
		"none":            {"none", ""},
		"none:some.thing": {"none", "some.thing"},
	} {
		out, err := ShadowsocksSingbox("ss://" + user + "@203.0.113.2:8388#n")
		require.NoError(t, err, user)
		options := out.Options.(*T.ShadowsocksOutboundOptions)
		require.Equal(t, want, [2]string{options.Method, options.Password}, user)
		require.Equal(t, "203.0.113.2", options.Server)
	}
	for _, user := range []string{"just.a.password", b64("no method here"), "aes-256-gcm:", b64("aes-256-gcm:")} {
		_, err := ShadowsocksSingbox("ss://" + user + "@203.0.113.2:8388#n")
		require.Error(t, err, user)
	}
}

// A chain without one of its hops connected without a word straight to the next server.
func TestH_ChainWithABrokenHop(t *testing.T) {
	const in = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.2:443?ipv6=1#in"
	for _, chain := range []string{
		in + " -> trojan://p@203.0.113.3:443?type=nosuch#out",
		in + " -> nosuch://p@203.0.113.3:443#out",
		"vless://id@203.0.113.4:443?type=nosuch#x -> " + in,
		in + " -> trojan://p@203.0.113.3:443?type=nosuch#middle -> wg://k@203.0.113.5:1?a=b#out",
	} {
		options, skipped, err := Ray2SingboxOptionsReport(context.Background(), goodLink+"\n"+chain+"\n"+goodLink, false)
		require.NoError(t, err, chain)
		require.Len(t, options.Outbounds, 2, chain)
		require.Empty(t, options.Endpoints, chain)
		require.Equal(t, []string{"good § 0", "good § 1"}, []string{options.Outbounds[0].Tag, options.Outbounds[1].Tag})
		require.Equal(t, 1, skipped.Count, chain)
		require.Nil(t, options.Experimental, chain)
	}
	options, skipped, err := Ray2SingboxOptionsReport(context.Background(), in+" -> trojan://p@203.0.113.3:443#out", false)
	require.NoError(t, err)
	require.Zero(t, skipped.Count)
	require.Len(t, options.Outbounds, 2)
	require.Equal(t, "out § 0", options.Outbounds[1].Options.(*T.VLESSOutboundOptions).Detour.Tag)
	require.Equal(t, map[string]bool{"in § 1": true}, options.Experimental.Monitoring.IPv6Declared)
}

func TestH_BadPercents(t *testing.T) {
	for text, want := range map[string]string{
		"": "", "a%20b": "a%20b", "50% off": "50%25 off", "%": "%25", "%4": "%254", "%%41%zz%4g": "%25%41%25zz%254g",
	} {
		require.Equal(t, want, escapeBadPercent(text))
	}
	// 100 KB took 30 seconds
	start := time.Now()
	_, err := GenerateConfigLite("vless://id@203.0.113.2:443?x="+strings.Repeat("%", 1<<20), false)
	require.NoError(t, err)
	require.Less(t, time.Since(start), 10*time.Second)
}

// "#@channel" made the base64 the server's address.
func TestH_VmessNameWithAt(t *testing.T) {
	encoded := b64(`{"v":"2","ps":"","add":"203.0.113.3","port":"443","id":"` + testUUID + `","net":"ws","tls":"tls"}`)
	for _, link := range []string{"vmess://" + encoded + "#@channel", "vmess://" + encoded + "?x=a@b#@channel"} {
		out, err := VmessSingbox(link)
		require.NoError(t, err)
		options := out.Options.(*T.VMessOutboundOptions)
		require.Equal(t, "203.0.113.3", options.Server)
		require.Equal(t, testUUID, options.UUID)
		require.Equal(t, "@channel", out.Tag)
	}
}

func TestH_TrojanPasswordWithColon(t *testing.T) {
	for user, want := range map[string]string{"pa:ss": "pa:ss", "pa%3Ass": "pa:ss", "pass": "pass", "a:b:c": "a:b:c"} {
		out, err := TrojanSingbox("trojan://" + user + "@203.0.113.2:443#n")
		require.NoError(t, err)
		require.Equal(t, want, out.Options.(*T.TrojanOutboundOptions).Password)
	}
}

func TestH_WireGuardConfBareAddress(t *testing.T) {
	endpoint, err := AWGSingboxTxt(`[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.0.0.2, fd00::2,
[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
Endpoint = 203.0.113.2:51820
AllowedIPs = 0.0.0.0/0, 192.0.2.1,
`)
	require.NoError(t, err)
	options := endpoint.Options.(*T.WireGuardEndpointOptions)
	require.Equal(t, "[10.0.0.2/32 fd00::2/128]", prefixText(options.Address))
	require.Equal(t, "[0.0.0.0/0 192.0.2.1/32]", prefixText(options.Peers[0].AllowedIPs))
	_, err = AWGSingboxTxt("[Interface]\nPrivateKey = x\nAddress = 10.0.0.300\n")
	require.ErrorContains(t, err, "invalid Address")
}

func prefixText(prefixes any) string { return fmt.Sprint(prefixes) }
