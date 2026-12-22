package ray2sing

import (
	"context"
	"encoding/base64"
	"testing"

	T "github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

const testUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// readAll reads content of which nothing may be left out.
func readAll(t *testing.T, content string, count int) []T.Outbound {
	t.Helper()
	options, skipped, err := Ray2SingboxOptionsReport(context.Background(), content, false)
	require.NoError(t, err, content)
	require.Zero(t, skipped.Count, content)
	require.Len(t, options.Outbounds, count, content)
	return options.Outbounds
}

// A link is found in a line with a bullet, a number, a label, quotes or invisible marks (hiddify-app#3016).
func TestH_LinksInText(t *testing.T) {
	const link = "vless://" + testUUID + "@203.0.113.2:443?type=ws&path=%2Fa#name"
	for _, line := range []string{
		"VLESS" + link[5:], " - " + link, "12. " + link, "Server 1: " + link, "`" + link + "`", "\"" + link + "\",",
		"\ufeff" + link, "\u200f" + link, "• " + link,
	} {
		out := readAll(t, line, 1)[0]
		require.Equal(t, "name § 0", out.Tag, line)
		require.Equal(t, "/a", out.Options.(*T.VLESSOutboundOptions).Transport.WebsocketOptions.Path, line)
	}
	out := readAll(t, link+" "+link, 2)
	require.Equal(t, "name § 0", out[0].Tag)
	// what is not a link of the line stays
	for _, line := range []string{"# " + link, "// " + link, "Endpoint = " + link, link + "2 -> " + link, "https://example.com/#x " + link} {
		if line[0] == 'v' {
			require.Equal(t, []string{line}, linksOfLine(line))
			continue
		}
		require.Equal(t, []string{line}, linksOfLine(line))
	}
}

func TestH_LinkServerRepair(t *testing.T) {
	for link, password := range map[string]string{
		"trojan://p@ss#w@203.0.113.2:443?type=tcp#n": "p@ss#w",
		"trojan://p#w@203.0.113.2:443#n":             "p#w",
		"trojan://p%ss@203.0.113.2:443?type=tcp#n":   "p%ss",
		"trojan://p%ss@203.0.113.2#n":                "p%ss",
		"trojan://p%40ss@203.0.113.2:443#n":          "p@ss",
		"trojan://p/s?s@203.0.113.2:443?type=tcp#n":  "p/s?s",
		"trojan://pw@ 203.0.113.2 : 443 ?type=tcp#n": "pw",
		"trojan://pw@203.0.113.2:443&type=tcp#n":     "pw",
		"trojan://pw@203.0.113.2:443?path=/@x:80#n":  "pw",
		"trojan://pw@203.0.113.2:443#n":              "pw",
		"trojan://pw@203.0.113.2:443?type=tcp#n":     "pw",
	} {
		out := readAll(t, link, 1)[0]
		options := out.Options.(*T.TrojanOutboundOptions)
		require.Equal(t, "n § 0", out.Tag, link)
		require.Equal(t, password, options.Password, link)
		require.Equal(t, "203.0.113.2", options.Server, link)
		require.EqualValues(t, 443, options.ServerPort, link)
	}
	out := readAll(t, "trojan://p#w@203.0.113.2:443#@chan:1", 1)[0]
	require.Equal(t, "@chan:1 § 0", out.Tag)
	require.Equal(t, "203.0.113.2", out.Options.(*T.TrojanOutboundOptions).Server)
	// the "@" of a name or a path is no server
	for _, link := range []string{
		"vless://" + testUUID + "@example.com:443?type=ws#by @chan:123",
		"vless://" + testUUID + "@example.com?type=ws&path=/@x:80#n",
		"vless://" + testUUID + "@[2001:db8::1]:443?type=ws#n",
	} {
		require.Equal(t, testUUID, readAll(t, link, 1)[0].Options.(*T.VLESSOutboundOptions).UUID, link)
	}
}

// A name with "@channel:2" in it became the server of the link, and its password was sent there.
func TestH_NameIsNoServer(t *testing.T) {
	const name = "#join @channel:2"
	for _, link := range []string{
		"trojan://pw@example.com" + name, "hysteria2://pw@example.com/" + name, "hysteria2://example.com:443" + name,
		"anytls://pw@example.com" + name, "ssh://u:p@example.com" + name, "naive+https://u:p@example.com" + name,
		"vless://" + testUUID + "@example.com" + name, "socks5://example.com" + name, "socks://example.com:1080" + name,
		"ss://" + b64("aes-256-gcm:pw") + "@example.com" + name, "ss://" + b64("aes-256-gcm:pw@example.com:443") + name,
		"trojan://pw@example.com#@channel:2", "trojan://pw@example.com#a@channel.com:80",
		"vmess://" + b64(`{"add":"example.com","port":443,"id":"`+testUUID+`","ps":"join @channel:2"}`) + "#@channel:2",
		"vmess://" + b64(`{"add":"example.com","port":443,"id":"`+testUUID+`"}`) + name,
	} {
		out := readAll(t, link, 1)[0]
		require.Contains(t, out.Tag, "@channel", link)
		require.Equal(t, "example.com", out.Options.(T.ServerOptionsWrapper).TakeServerOptions().Server, link)
	}
}

func TestH_VmessForms(t *testing.T) {
	json := `{"add":"203.0.113.3","port":443,"id":"` + testUUID + `","net":"ws","type":"none","path":"/p","tls":"tls","ps":"n"}`
	encoded := b64(json)
	for _, link := range []string{
		"vmess://" + encoded, "vmess://" + encoded + "#x", "vmess://" + encoded + "?x=1", "vmess://" + json,
		"vmess://" + b64("\ufeff"+json), "vmess://" + encoded[:40] + " " + encoded[40:],
		"vmess://" + testUUID + "@203.0.113.3:443?type=ws&security=tls&path=/p#n",
		"vmess://" + b64("auto:"+testUUID+"@203.0.113.3:443") + "?remarks=n&obfs=websocket&path=/p&tls=1",
	} {
		out := readAll(t, link, 1)[0]
		options := out.Options.(*T.VMessOutboundOptions)
		require.Equal(t, "n § 0", out.Tag, link)
		require.Equal(t, testUUID, options.UUID, link)
		require.Equal(t, "203.0.113.3", options.Server, link)
		require.EqualValues(t, 443, options.ServerPort, link)
		require.Equal(t, "auto", options.Security, link)
		require.NotNil(t, options.TLS, link)
		require.Equal(t, "/p", options.Transport.WebsocketOptions.Path, link)
	}
}

func TestH_LinkValues(t *testing.T) {
	const link = "vless://" + testUUID + "@203.0.113.2:443?"
	read := func(query string) *T.VLESSOutboundOptions {
		return readAll(t, link+query+"#n", 1)[0].Options.(*T.VLESSOutboundOptions)
	}
	require.Equal(t, "/50%25", read("type=ws&path=/50%").Transport.WebsocketOptions.Path)
	require.Equal(t, "/50%25", read("type=httpupgrade&path=%2F50%25").Transport.HTTPUpgradeOptions.Path)
	require.NotNil(t, read("type=WS&security=TLS").TLS)
	reality := read("security=Reality&fp=chrome131&sid=ab,cd&pbk=a+b/c=&flow=none")
	require.Equal(t, "chrome", reality.TLS.UTLS.Fingerprint)
	require.Equal(t, "ab", reality.TLS.Reality.ShortID)
	require.Equal(t, "a-b_c", reality.TLS.Reality.PublicKey)
	require.Empty(t, reality.Flow)
	require.Equal(t, "xtls-rprx-vision", read("security=tls&flow=xtls-rprx-vision-udp443").Flow)
	require.Equal(t, "hellochrome_131", read("security=tls&fp=HelloChrome_131").TLS.UTLS.Fingerprint)

	for _, extra := range []string{"notjson", "%257B%2522noGRPCHeader%2522%253Atrue%257D", "%7B%22noGRPCHeader%22%3Atrue%2C%22noSSEHeader%22%3A%22x%22%7D"} {
		xhttp := read("type=xhttp&host=h&extra=" + extra).Transport.XHTTPOptions
		require.Equal(t, "h", xhttp.Host)
		require.Equal(t, extra != "notjson", xhttp.NoGRPCHeader, extra)
	}
	require.Equal(t, []string{`mkcp-legacy{}`}, maskJSON(t, read("type=kcp&headerType=weird").FinalMask))
	// the names of Xray 26.3
	require.Equal(t, []string{`mkcp-legacy{"value":"x"}`, `mkcp-legacy{"header":"wechat"}`},
		maskJSON(t, read(`type=kcp&fm={"udp":[{"type":"mkcp-aes128gcm","settings":{"password":"x"}},{"type":"header-wechat"}]}`).FinalMask))

	ss := readAll(t, "ss://"+b64("AES-256-GCM:pw")+"@203.0.113.2:443/?plugin=simple-obfs;obfs=http#n", 1)[0].Options.(*T.ShadowsocksOutboundOptions)
	require.Equal(t, "aes-256-gcm", ss.Method)
	require.Equal(t, "obfs-local", ss.Plugin)
	require.Equal(t, "obfs=http", ss.PluginOptions)
}

// what can not be read is told, with no part of the link
func TestH_UnreadableStaysTold(t *testing.T) {
	_, skipped, err := Ray2SingboxOptionsReport(context.Background(), goodLink+"\nvless://secret@secret host:44x3/?a#n\nssr://c2VjcmV0", false)
	require.NoError(t, err)
	require.Equal(t, 2, skipped.Count)
	require.NotContains(t, skipped.FirstReason, "secret")
}
