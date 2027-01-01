package ray2sing

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	T "github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/require"
	"github.com/xtls/xray-core/infra/conf"
)

// testLinks are the links that the tests of this repository and its example page read: every form of a link
// that had something to be tested.
func testLinks(t *testing.T) []string {
	var files []string
	for _, pattern := range []string{"*_test.go", "../ray2sing_test/*.go", "../main.go"} {
		found, err := filepath.Glob(pattern)
		require.NoError(t, err)
		files = append(files, found...)
	}
	var links []string
	seen := map[string]bool{}
	for _, file := range files {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		require.NoError(t, err)
		ast.Inspect(parsed, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			text, err := strconv.Unquote(literal.Value)
			if err == nil && !seen[text] && strings.Contains(text, "://") && !strings.Contains(text, "ssconf://") {
				seen[text] = true
				links = append(links, text)
			}
			return true
		})
	}
	return links
}

// Every proxy that is read from a link is written as a link that is read as the same proxy.
func TestH_LinksBothWays(t *testing.T) {
	kinds := map[string]int{}
	for _, link := range append(testLinks(t), moreLinks...) {
		if strings.HasPrefix(link, "x") { // for the Xray outbound, which has no link
			continue
		}
		options, err := Ray2SingboxOptions(context.Background(), link, false)
		if err != nil {
			continue
		}
		exported := SingboxLinks(options)
		for _, skipped := range exported.Skipped.Links {
			t.Errorf("no link: %s\n%.300s", skipped.Reason, link)
		}
		for _, written := range exported.Links {
			kinds[linkScheme(written.Link)]++
			if len(written.Lost) > 0 {
				t.Errorf("lost %v\n%.400s\n%.400s", written.Lost, link, written.Link)
			}
		}
	}
	t.Log(kinds)
	for _, p := range protocols() {
		if p.kind != "" && len(p.schemes) > 0 && kinds[p.schemes[0]] == 0 {
			t.Errorf("no test has a %s link", p.schemes[0])
		}
	}
}

const exportID = "b831381d-6324-4d53-ad4f-8cda48b30811"

// moreLinks have what no link of the other tests has.
var moreLinks = []string{
	"mierus://user:pa%3Ass@192.0.2.1?profile=default&port=6666&port=9998-9999&protocol=TCP&protocol=UDP&multiplexing=MULTIPLEXING_HIGH&handshake-mode=HANDSHAKE_NO_WAIT#mieru",
	"soar://t.example.com?pk=" + "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" + "&resolvers=192.0.2.53,192.0.2.54&smart_pool=0&country=ir&hold=2s&max_qname=120#soar",
	"ovpn://" + base64.StdEncoding.EncodeToString([]byte(`client
dev tun
proto udp
remote vpn.example.com 1194
remote 192.0.2.7 443 tcp
cipher AES-256-GCM
auth SHA256
keepalive 10 60
verify-x509-name "a server" name
pull-filter ignore "route 10.0.0.0"
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
</ca>
key-direction 1
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
00ff
-----END OpenVPN Static key V1-----
</tls-auth>
`)) + "?user=me%40x&pass=p%23%20w#vpn",
	"vless://" + exportID + "@[2001:db8::1]:443?security=tls&sni=a.example&alpn=h2,http/1.1&type=xhttp&mode=packet-up&path=/p%3Fa%3Db&host=h.example&extra=" +
		`%7B%22xPaddingBytes%22%3A%2250-60%22%2C%22noGRPCHeader%22%3Atrue%2C%22sessionIDPlacement%22%3A%22cookie%22%2C%22xmux%22%3A%7B%22maxConcurrency%22%3A%2216-32%22%7D%2C%22headers%22%3A%7B%22X-a%22%3A%221%22%7D%2C%22h2Params%22%3A%7B%22pingTimeout%22%3A15000000000%7D%2C` +
		`%22downloadSettings%22%3A%7B%22address%22%3A%22d.example%22%2C%22port%22%3A8443%2C%22network%22%3A%22xhttp%22%2C%22security%22%3A%22tls%22%2C%22tlsSettings%22%3A%7B%22serverName%22%3A%22d.example%22%7D%2C%22xhttpSettings%22%3A%7B%22path%22%3A%22%2Fd%22%2C%22scMaxEachPostBytes%22%3A%22500000%22%7D%7D%7D#نام با # و %25`,
	"vless://" + exportID + "@192.0.2.1:443?security=reality&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=ab&sni=a.example&fp=firefox&flow=xtls-rprx-vision&ipv6=1#in -> ss://" +
		"YWVzLTI1Ni1nY206cGFzcw@192.0.2.2:8388#hop -> trojan://p@192.0.2.3:443?fragment=tlshello,1-5,2-4#last",
	"hysteria2://a%3Ab@192.0.2.1:443,20000-30000?obfs=gecko&obfs-password=x&sni=a.example&hopInterval=5-10&fm=" +
		`%7B%22quicParams%22%3A%7B%22brutalUp%22%3A%22100%20mbps%22%2C%22brutalDown%22%3A%2250%20mbps%22%2C%22bbrProfile%22%3A%22standard%22%2C%22maxIdleTimeout%22%3A40%7D%7D#hy2`,
	"wireguard://cGsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@192.0.2.1:500?publickey=cHViAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=&address=172.16.0.2/32&reserved=1,2,3&jc=4&jmin=40&jmax=70&i1=%3Cr%202%3E#warp",
}

func readTestOptions(t *testing.T, content string) *T.Options {
	var options T.Options
	require.NoError(t, sjson.UnmarshalContext(storedContext(), []byte(content), &options))
	return &options
}

// What a link has no place for is told, and the names of options are all that is told.
func TestH_LinkTellsWhatItLost(t *testing.T) {
	options := readTestOptions(t, `{"outbounds": [
		{"type": "trojan", "tag": "a", "server": "192.0.2.1", "server_port": 443, "password": "secret-password", "connect_timeout": "3s",
			"tls": {"enabled": true, "server_name": "a.example", "min_version": "1.3"}},
		{"type": "vless", "tag": "plain", "server": "a.example", "server_port": 80, "uuid": "`+exportID+`", "multiplex": {"enabled": true, "max_streams": 8}},
		{"type": "socks", "tag": "s", "server": "192.0.2.1", "server_port": 1080},
		{"type": "trojan", "tag": "ws", "server": "192.0.2.1", "server_port": 443, "password": "p", "tls": {"enabled": true}, "transport": {"type": "ws", "path": "/p"}},
		{"type": "trojan", "tag": "grpc", "server": "192.0.2.1", "server_port": 443, "password": "p", "tls": {"enabled": true}, "transport": {"type": "grpc", "service_name": "s", "idle_timeout": "15s", "ping_timeout": "15s"}}
	]}`)
	exported := SingboxLinks(options)
	require.Zero(t, exported.Skipped.Count, exported.Skipped)
	require.Len(t, exported.Links, 5)
	require.Equal(t, []string{"connect_timeout", "tls.min_version"}, exported.Links[0].Lost)
	require.Empty(t, exported.Links[1].Lost)
	require.Empty(t, exported.Links[2].Lost)
	require.Empty(t, exported.Links[3].Lost, "no ALPN is the one of the transport")
	require.Empty(t, exported.Links[4].Lost)
	require.Equal(t, 5, strings.Count(exported.String(), "://"))
}

// A link that would be read as another proxy is not given, and the reason has no part of the proxy.
func TestH_NoLinkToAnotherProxy(t *testing.T) {
	exported := SingboxLinks(readTestOptions(t, `{"outbounds": [
		{"type": "trojan", "tag": "a § 3", "server": "192.0.2.1", "server_port": 443, "password": "`+base64.StdEncoding.EncodeToString([]byte("user:secret"))+`"},
		{"type": "shadowtls", "tag": "b", "server": "192.0.2.1", "server_port": 443, "version": 3, "password": "secret-password"},
		{"type": "trojan", "tag": "c", "server": "192.0.2.1", "server_port": 443, "password": "secret-password", "detour": "group"},
		{"type": "trojan", "tag": "d", "server": "192.0.2.1", "server_port": 443, "password": "secret-password", "detour": "e"},
		{"type": "trojan", "tag": "e", "server": "192.0.2.1", "server_port": 443, "password": "secret-password", "detour": "d"},
		{"type": "selector", "tag": "group", "outbounds": ["a § 3"]}
	]}`))
	require.Empty(t, exported.Links)
	var reasons []string
	for _, skipped := range exported.Skipped.Links {
		reasons = append(reasons, skipped.Name+" "+skipped.Reason)
	}
	require.Equal(t, []string{
		"a trojan: a link has no form for its password",
		"b shadowtls: it has no link format",
		"c trojan: the proxy it connects through was not found, or is a group",
		"d trojan: it connects through itself",
		"e trojan: it connects through itself",
	}, reasons)
}

// A hop is written behind the links of the proxies that use it, and has no link of its own.
func TestH_LinksOfHops(t *testing.T) {
	exported := SingboxLinks(readTestOptions(t, `{"outbounds": [
		{"type": "trojan", "tag": "a § 1", "server": "192.0.2.1", "server_port": 443, "password": "p", "detour": "hop", "tls": {"enabled": true}},
		{"type": "trojan", "tag": "b § 2", "server": "192.0.2.2", "server_port": 443, "password": "p", "detour": "hop", "tls": {"enabled": true}},
		{"type": "socks", "tag": "hop", "server": "192.0.2.3", "server_port": 1080, "detour": "direct"},
		{"type": "direct", "tag": "direct"}
	], "experimental": {"monitoring": {"ipv6_declared": {"a § 1": false}}}}`))
	require.Zero(t, exported.Skipped.Count, exported.Skipped)
	require.Equal(t, "trojan://p@192.0.2.1:443?type=tcp&security=tls&sni=192.0.2.1&ipv6=0#a -> socks://192.0.2.3:1080#hop\n"+
		"trojan://p@192.0.2.2:443?type=tcp&security=tls&sni=192.0.2.2#b -> socks://192.0.2.3:1080#hop", exported.String())
	require.Equal(t, "a", exported.Links[0].Name)
}

// The Xray outbounds of links are ones that Xray itself takes, and are read as the same proxies.
func TestH_XrayBothWays(t *testing.T) {
	links := []string{
		"vless://" + exportID + "@example.com:443?security=tls&sni=a.example&fp=chrome&type=ws&path=/p%3Fed%3D2048&host=h.example#ws",
		"vless://" + exportID + "@example.com:443?security=tls&sni=a.example&type=httpupgrade&path=/p&host=h.example#upgrade",
		"trojan://p@example.com:443?security=tls&sni=a.example&type=grpc&serviceName=s&fragment=tlshello,1-5,2-4#grpc",
		"ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388#ss",
		"socks5://u:p@192.0.2.9:1080#socks",
		"http://u:p@192.0.2.9:3128#http",
	}
	links = append(links, moreLinks[3], moreLinks[4], moreLinks[5])
	options, err := Ray2SingboxOptions(context.Background(), strings.Join(links, "\n"), false)
	require.NoError(t, err)
	xray, lost, skipped := XrayConfig(options)
	require.Zero(t, skipped.Count, skipped)
	require.Empty(t, lost)
	content, err := json.Marshal(xray)
	require.NoError(t, err)
	var config conf.Config
	require.NoError(t, json.Unmarshal(content, &config))
	_, err = config.Build()
	require.NoError(t, err)
	require.Len(t, config.OutboundConfigs, len(links)+2, "two hops")
	require.Equal(t, "hop", config.OutboundConfigs[7].StreamSetting.SocketSettings.DialerProxy)
}

// Xray refuses a whole config for one outbound with something it does not have: that one is left out.
func TestH_NotForXray(t *testing.T) {
	links := []string{
		"vless://" + exportID + "@example.com:443?security=tls&type=http&path=/p#h2",
		"trojan://p@example.com:443?security=tls&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22oob%22%2C%22settings%22%3A%7B%22bytes%22%3A%5B1%5D%7D%7D%5D%7D#oob",
		"tuic://" + exportID + ":p@example.com:443?sni=a.example#tuic",
		"trojan://p@example.com:443?security=tls&insecure=1#insecure",
	}
	options, err := Ray2SingboxOptions(context.Background(), strings.Join(links, "\n"), false)
	require.NoError(t, err)
	_, lost, skipped := XrayConfig(options)
	require.Equal(t, 3, skipped.Count)
	require.Equal(t, "vless: Xray no longer has the HTTP/2 transport", skipped.Links[0].Reason)
	require.Equal(t, "trojan: Xray has no finalmask oob", skipped.Links[1].Reason)
	require.Equal(t, map[string][]string{"insecure": {"tls.insecure"}}, lost)
}

// A hop that is in the profile by itself too, as reading an Xray config makes it, is one outbound there: else each
// way there and back would add another.
func TestH_XrayHopOnce(t *testing.T) {
	const hop = "trojan://p@192.0.2.3:443?sni=a.example"
	text := "trojan://p@192.0.2.1:443?sni=a.example#a -> " + hop + "#hop\n" + hop + "#hop\n" + hop + "1#hop"
	for range 3 {
		options, err := Ray2SingboxOptions(context.Background(), text, false)
		require.NoError(t, err)
		config, lost, skipped := XrayConfig(options)
		require.Empty(t, lost)
		require.Zero(t, skipped.Count)
		content, err := json.Marshal(config)
		require.NoError(t, err)
		var read struct{ Outbounds []struct{ Tag string } }
		require.NoError(t, json.Unmarshal(content, &read))
		var tags []string
		for _, outbound := range read.Outbounds {
			tags = append(tags, outbound.Tag)
		}
		require.Equal(t, []string{"a", "hop", "hop 2"}, tags)
		var parsed any
		require.NoError(t, json.Unmarshal(content, &parsed))
		text, _, _ = XrayLinks(parsed)
	}
}

// Of the xhttpSettings of a download leg only the path, the host and the headers were read.
func TestH_XHTTPDownloadSettings(t *testing.T) {
	options, err := Ray2SingboxOptions(context.Background(), moreLinks[3], false)
	require.NoError(t, err)
	download := options.Outbounds[0].Options.(*T.VLESSOutboundOptions).Transport.XHTTPOptions.Download
	require.Equal(t, "/d", download.Path)
	require.EqualValues(t, 500000, download.ScMaxEachPostBytes.To)
}
