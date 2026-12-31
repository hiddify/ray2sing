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

const goodLink = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.1:443?type=ws&security=tls#good"

func readVLESS(t *testing.T, link string) (string, *T.VLESSOutboundOptions) {
	t.Helper()
	// next to a link that is read: alone, a link that is not would fail the whole content
	options, skipped, err := Ray2SingboxOptionsReport(context.Background(), goodLink+"\n"+link, false)
	require.NoError(t, err)
	require.Equal(t, &SkippedLinks{}, skipped)
	require.Len(t, options.Outbounds, 2)
	return options.Outbounds[1].Tag, options.Outbounds[1].Options.(*T.VLESSOutboundOptions)
}

func maskJSON(t *testing.T, masks *T.FinalMaskOptions) (out []string) {
	t.Helper()
	require.NotNil(t, masks)
	for _, mask := range masks.UDP {
		out = append(out, mask.Type+string(mask.Settings))
	}
	return
}

// hiddify-app#3016: links other apps show were left out of the profile, with no word about it.
func TestH_KCPLinks(t *testing.T) {
	const link = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.2:4443?encryption=none&security=none&type="
	for query, want := range map[string][]string{
		"kcp":                                    {`mkcp-legacy{}`},
		"mkcp":                                   {`mkcp-legacy{}`},
		"kcp&headerType=none":                    {`mkcp-legacy{}`},
		"kcp&headerType=wechat-video&seed=a%20b": {`mkcp-legacy{"value":"a b"}`, `mkcp-legacy{"header":"wechat"}`},
		"kcp&headerType=dns&host=example.com":    {`mkcp-legacy{}`, `mkcp-legacy{"header":"dns","value":"example.com"}`},
		"kcp&seed=x&fm=" + `%7B%22udp%22%3A%5B%7B%22type%22%3A%22mkcp-legacy%22%2C%22settings%22%3A%7B%22value%22%3A%22y%22%7D%7D%5D%7D`: {`mkcp-legacy{"value":"y"}`},
		"kcp&seed=x&dialMode=oob.1": {`mkcp-legacy{"value":"x"}`},
	} {
		_, options := readVLESS(t, link+query+"#kcp")
		require.Equal(t, "mkcp", options.Transport.Type, query)
		require.Equal(t, want, maskJSON(t, options.FinalMask), query)
	}
	_, options := readVLESS(t, link+"kcp&mtu=1200&tti=20#kcp")
	require.Equal(t, T.V2RayKCPOptions{MTU: 1200, TTI: 20}, options.Transport.KCPOptions)

	vmess := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"k","add":"203.0.113.3","port":"443","id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","net":"kcp","type":"srtp","path":"seed"}`))
	parsed, err := GenerateConfigLite(vmess, false)
	require.NoError(t, err)
	vmessOptions := parsed.Outbounds[0].Options.(*T.VMessOutboundOptions)
	require.Equal(t, "mkcp", vmessOptions.Transport.Type)
	require.Equal(t, []string{`mkcp-legacy{"value":"seed"}`, `mkcp-legacy{"header":"srtp"}`}, maskJSON(t, vmessOptions.FinalMask))
}

func TestH_OtherLinksLeftOut(t *testing.T) {
	const link = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.2:443?security=tls&type="
	for query, transport := range map[string]string{
		"splithttp&path=%2Fa":    "xhttp",
		"xhttp&path=%2Fa&extra=": "xhttp",
		"h2&path=%2Fa":           "http",
	} {
		_, options := readVLESS(t, link+query+"#x")
		require.Equal(t, transport, options.Transport.Type, query)
		require.Nil(t, options.FinalMask)
	}
	name, _ := readVLESS(t, link+"tcp#50% off")
	require.Equal(t, "50% off § 1", name)
	name, _ = readVLESS(t, link+"tcp#50%25%20off")
	require.Equal(t, "50% off § 1", name)
}

func TestH_SkippedLinksAreTold(t *testing.T) {
	options, skipped, err := Ray2SingboxOptionsReport(context.Background(), goodLink+`
vless://secretuuid@secret-host.example:443?type=nosuch#secret-name
happ://crypt3/c2VjcmV0
vless://secretuuid@203.0.113.9:443?type=tcp&sni=fake_ip_for_sub_link#10GB left
vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.4:443?type=tcp#a -> b
`, false)
	require.NoError(t, err)
	require.Len(t, options.Outbounds, 2)
	require.Equal(t, &SkippedLinks{Count: 2, FirstReason: "vless:// unknown transport type: nosuch", Links: []SkippedLink{
		{Number: 2, Name: "secret-name", Reason: "vless:// unknown transport type: nosuch"},
		{Number: 3, Reason: "not supported: happ://"},
	}}, skipped)
}

// hiddify-core#284: one link whose outbound can not be stored failed the whole subscription.
func TestH_LinkThatCanNotBeStoredIsLeftOut(t *testing.T) {
	options, skipped, err := Ray2SingboxOptionsReport(context.Background(), goodLink+`
# a comment is not counted
hysteria2://secretpass@203.0.113.5:443?sni=example.com&obfs=nosuch&obfs-password=secretobfs#a
vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.1:8080?security=none&type=nosuch&path=/a#b
hysteria2://pass@203.0.113.5:443?sni=example.com&obfs=salamander&obfs-password=x#c
`, false)
	require.NoError(t, err)
	require.Len(t, options.Outbounds, 2)
	require.Equal(t, []SkippedLink{
		{Number: 2, Name: "a", Reason: "hysteria2:// unknown obfs type: nosuch"},
		{Number: 3, Name: "b", Reason: "vless:// unknown transport type: nosuch"},
	}, skipped.Links)
}

// hiddify-app#3201: an fm= that could not be read left out a server that other apps connect to.
func TestH_FieldsThatCanNotBeReadAreTold(t *testing.T) {
	read := func(link string) (T.DialerOptions, *SkippedLinks) {
		options, skipped, err := Ray2SingboxOptionsReport(context.Background(), link+"#a", false)
		require.NoError(t, err, link)
		require.Len(t, options.Outbounds, 1, link)
		return options.Outbounds[0].Options.(T.DialerOptionsWrapper).TakeDialerOptions(), skipped
	}
	const vless = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.1:8080?security=none"
	for _, fm := range []string{"https://t.me/x", "{", `%7B%22tcp%22%3A%5B`, "none", "1", `"x"`, "[]"} {
		for _, link := range []string{vless + "&type=ws&fm=", "trojan://pass@203.0.113.1:8080?type=ws&fm="} {
			dialer, skipped := read(link + fm)
			require.Zero(t, skipped.Count, fm)
			require.Nil(t, dialer.FinalMask, fm)
			require.Len(t, dialer.FieldErrors, 1, fm)
			require.Equal(t, "fm", dialer.FieldErrors[0].Field)
			require.NotEmpty(t, dialer.FieldErrors[0].Reason)
			require.NotContains(t, dialer.FieldErrors[0].Reason, "t.me", "no value of the link")
		}
	}
	// each field on its own; the masks an mKCP link has of its own stay
	dialer, _ := read(vless + "&type=kcp&seed=x&dialMode=tfo&fm={")
	require.Len(t, dialer.FinalMask.UDP, 1)
	require.Equal(t, []string{"fm", "dialMode"}, []string{dialer.FieldErrors[0].Field, dialer.FieldErrors[1].Field})
	dialer, _ = read(vless + "&type=kcp&seed=x&dialMode=oob.0&fm={")
	require.Len(t, dialer.FinalMask.UDP, 1)
	require.Len(t, dialer.FinalMask.TCP, 1)
	require.Len(t, dialer.FieldErrors, 1)
	// the extra of XHTTP was dropped without a word
	dialer, _ = read(vless + "&type=xhttp&extra=nojson")
	require.Equal(t, "extra", dialer.FieldErrors[0].Field)
	dialer, _ = read(vless + `&type=xhttp&extra={"noGRPCHeader":"sekretvalue"}`)
	require.Equal(t, []T.FieldError{{Field: "extra.no_grpc_header", Reason: "not of the right type: string"}}, dialer.FieldErrors)
	dialer, _ = read(vless + `&type=xhttp&extra={"noGRPCHeader":true}`)
	require.Empty(t, dialer.FieldErrors)
	dialer, _ = read(vless + "&type=ws&extra=nojson")
	require.Empty(t, dialer.FieldErrors, "not used by this transport")

	// hysteria2: the rest of quicParams is used, and a mask left out does not take the link's obfs with it
	options, _, err := Ray2SingboxOptionsReport(context.Background(), `hysteria2://pass@203.0.113.5:443?obfs=salamander&obfs-password=x&fm={"udp":[{"type":"salamander","settings":{"password":"x"}},{"type":"nosuch"}],"quicParams":{"congestion":"nosuch","brutalDown":"100 mbps","maxIdleTimeout":30}}#a`, false)
	require.NoError(t, err)
	hysteria := options.Outbounds[0].Options.(*T.Hysteria2OutboundOptions)
	require.NotNil(t, hysteria.Obfs)
	require.NotZero(t, hysteria.DownMbps)
	require.NotZero(t, hysteria.IdleTimeout)
	require.Nil(t, hysteria.FinalMask)
	require.Equal(t, []string{"fm quicParams.congestion", "fm"}, []string{hysteria.FieldErrors[0].Field, hysteria.FieldErrors[1].Field})
}

// The reason reaches the user and the logs: it may name a kind that is not known, and no other value.
func TestH_ReasonHasNoValueOfTheLink(t *testing.T) {
	vmess := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"sekrethost.example","port":"sekretport","id":"sekretuuid","ps":"sekretname","net":"ws","path":"/sekretpath"}`))
	for link, values := range map[string][]string{
		"vless://sekretuuid:sekretpass@sekrethost.example:8443/sekretpath?type=ws&sni=sekret%20sni&pbk=sekretkey&fm=%7B%22a%22%3A%22sekretjson%22%7D#sekretname": {
			"sekretuuid", "sekretpass", "sekrethost.example", "sekretpath", "sekret sni", "sekret%20sni", "sekretkey", "sekretjson", "sekretname"},
		vmess: {"sekrethost.example", "sekretport", "sekretuuid", "sekretname", "/sekretpath"},
		"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:sekretpass")) + "@sekrethost.example:1#x": {"sekretpass", "sekrethost.example"},
		"[Interface]\nPrivateKey = sekretkey=\nAddress = 10.9.8.7/32":                                             {"sekretkey=", "10.9.8.7/32"},
	} {
		for _, value := range values {
			require.NotContains(t, redact("bad value: "+value+" here", link), "sekret", "%s in %s", value, link)
			require.NotContains(t, redact("bad value: "+value+" here", link), "10.9.8.7")
		}
	}
	require.Equal(t, "unknown obfs type: xplus", redact("unknown obfs type: xplus", "hysteria2://sekret@h.example:1?obfs=xplus"))
}

// One link with very many parameters held up the reading of its whole subscription for minutes.
func TestH_ReasonOfAVeryLongLink(t *testing.T) {
	var link strings.Builder
	link.WriteString("vless://x@h.example:44x?")
	for i := range 40000 {
		fmt.Fprintf(&link, "k%d=v%06d&", i, i)
	}
	started := time.Now()
	reason := redact(`parse port "44x" of `+link.String(), link.String())
	require.Less(t, time.Since(started), 10*time.Second)
	require.NotContains(t, reason, "v000000")
	require.NotContains(t, redact("bad v000001"+strings.Repeat(" v000002", 5000), link.String()), "v00000")
	require.NotContains(t, redact(`ParsePrefix("fd00::sekret/128"): ParseAddr("fd00::sekret")`, "[Interface]\nAddress = 10.9.8.7/32, fd00::sekret/128"), "sekret")
	// a value that the cut of a long message goes through
	secret := strings.Repeat("sekret", 1000)
	for _, before := range []int{0, 1500, 4000, 4090} {
		require.NotContains(t, redact(strings.Repeat("a ", before/2)+secret+" bad", "vless://x@h.example:1?k="+secret), "sekret")
		require.NotContains(t, redact(strings.Repeat("b", 3000)+" "+strings.Repeat("a ", before/8)+secret, "vless://x@h.example:1?l="+strings.Repeat("b", 3000)+"&k="+secret), "sekret")
	}
	require.NotContains(t, redact(`netip.ParsePrefix("fd00::sekret/128")`, "wireguard://k@h.example:1?address=10.9.8.7/32,fd00::sekret/128"), "sekret")
}

func TestH_NameOfALinkLeftOut(t *testing.T) {
	vmess := base64.StdEncoding.EncodeToString([]byte(`{"add":"203.0.113.1","ps":"in the json"}`))
	for link, want := range map[string]string{
		"vless://u@h.example:1?type=x#%D9%BE%D8%AA%D8%B1%D9%86%DB%8C%D9%87%D8%A7%201": "پترنیها 1",
		"vless://u@h.example:1?type=x#50% off":                                        "50% off",
		"vless://u@h.example:1?type=x#a -> b":                                         "a -> b",
		"vless://u@h.example:1?type=x#first -> trojan://p@h.example:1#second":         "first",
		"vless://u@h.example:1?type=x":                                                "",
		"vmess://" + vmess:                                                            "in the json",
		"vmess://broken#outside":                                                      "outside",
		"text with a # sign":                                                          "",
		"trojan://p@h.example:1#two%0Alines":                                          "two lines",
	} {
		require.Equal(t, want, cleanName(linkName(link)), link)
	}
	require.Len(t, []rune(cleanName(strings.Repeat("ن", 5000))), maxLinkName+1)
}
