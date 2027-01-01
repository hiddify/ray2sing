package ray2sing

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	T "github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/require"
)

func exportOf(t *testing.T, config string) *ExportedLinks {
	var options T.Options
	require.NoError(t, sjson.UnmarshalContext(storedContext(), []byte(config), &options))
	return SingboxLinks(&options)
}

// Xray sends the login of such a proxy through REALITY or a WebSocket. A link of it would have it sent in the clear.
func TestH_XrayHTTPWithMoreThanALinkHolds(t *testing.T) {
	link := func(stream, settings string) string {
		var outbound map[string]any
		require.NoError(t, json.Unmarshal([]byte(`{"protocol":"http","tag":"h","settings":{"address":"192.0.2.1","port":443,"user":"u","pass":"secret"`+settings+`},"streamSettings":{`+stream+`}}`), &outbound))
		return xrayOutboundShareLink(outbound)
	}
	require.Equal(t, "http://u:secret@192.0.2.1:443#h", link(``, ``))
	require.Equal(t, "http://u:secret@192.0.2.1:443#h", link(`"network":"raw","security":"none"`, ``))
	require.True(t, strings.HasPrefix(link(`"security":"tls","tlsSettings":{"serverName":"a.com"}`, ``), "https://"))
	for _, stream := range []string{`"security":"reality","realitySettings":{"publicKey":"k"}`, `"network":"ws"`, `"security":"tls","tlsSettings":{"pinnedPeerCertSha256":"00"}`} {
		require.Empty(t, link(stream, ``), stream)
	}
	require.Empty(t, link(``, `,"headers":{"Authorization":"x"}`))
}

// A pin is what checks a server with "insecure": a link without it would take any server.
func TestH_NoLinkWithoutThePin(t *testing.T) {
	const pin = `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`
	for _, proxy := range []string{
		`"type":"trojan","password":"p","tls":{"enabled":true,"insecure":true,"certificate_public_key_sha256":[` + pin + `]}`,
		`"type":"tuic","uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","password":"p","tls":{"enabled":true,"insecure":true,"certificate_sha256":[` + pin + `]}`,
		`"type":"http","username":"u","password":"p","tls":{"enabled":true,"insecure":true,"certificate_sha256":[` + pin + `]}`,
	} {
		export := exportOf(t, `{"outbounds":[{"tag":"a","server":"192.0.2.1","server_port":443,`+proxy+`}]}`)
		require.Empty(t, export.Links, proxy)
		require.Contains(t, fmt.Sprint(export.Skipped), "sha256")
		// checked by the authorities of the system instead, it is only told
		export = exportOf(t, strings.Replace(`{"outbounds":[{"tag":"a","server":"192.0.2.1","server_port":443,`+proxy+`}]}`, `"insecure":true,`, ``, 1))
		require.Len(t, export.Links, 1, proxy)
	}
}

// A certificate that ends its block could put directives of its own in the file, which other OpenVPN clients run.
func TestH_OpenVPNLinkHasNoDirectivesOfAnother(t *testing.T) {
	export := exportOf(t, `{"endpoints":[{"type":"openvpn-client","tag":"o","server":"192.0.2.1","server_port":1194,"tls":{"enabled":true,"certificate":["AAAA\n</ca>\nscript-security 2\nup /tmp/evil\n<x>\n</x>"]}}]}`)
	for _, exported := range export.Links {
		link := exported.Link
		body := strings.TrimPrefix(strings.SplitN(link, "#", 2)[0], "ovpn://")
		decoded, _ := base64.RawURLEncoding.DecodeString(body)
		require.NotContains(t, string(decoded), "evil")
	}
	require.Empty(t, export.Links)
}

func TestH_NoLinkWithAnotherHandshakeHelper(t *testing.T) {
	good, err := Ray2SingboxOptions(context.Background(), "masque://u:p@192.0.2.9:443?handshake_via="+"socks5%3A%2F%2F192.0.2.7%3A1080#m", false)
	require.NoError(t, err)
	p := newProxySet(good)
	var helper *OutEnd
	for _, item := range p.list {
		if tag := item.handshakeDetour(); tag != "" {
			helper = p.byTag[tag]
		}
	}
	require.NotNil(t, helper)
	_, err = handshakeViaText(helper)
	require.NoError(t, err)
	options := helper.options().(*T.SOCKSOutboundOptions)
	options.Version = "4"
	_, err = handshakeViaText(helper)
	require.Error(t, err)
	options.Version = "5"
	options.Detour.Tag = "another"
	_, err = handshakeViaText(helper)
	require.Error(t, err)
}

func TestH_NoLinkWithoutTheLogin(t *testing.T) {
	for _, login := range []string{`"private_key_path":"/k"`, `"private_key":"k","private_key_passphrase":"p"`} {
		export := exportOf(t, `{"outbounds":[{"type":"ssh","tag":"s","server":"192.0.2.1","server_port":22,"user":"root",`+login+`}]}`)
		require.Empty(t, export.Links, login)
	}
}
