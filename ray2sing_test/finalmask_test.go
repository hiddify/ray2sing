package ray2sing_test

import (
	"context"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/hiddify/ray2sing/ray2sing"
	"github.com/sagernet/sing-box/option"
)

const fragmentFinalMask = `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"1-104","delay":"0","maxSplit":"0"}},{"type":"fragment","settings":{"packets":"1-1","length":"1-114","delay":"1","maxSplit":"11"}}]}`

func finalMaskOf(t *testing.T, link string) *option.FinalMaskOptions {
	t.Helper()
	options, err := ray2sing.Ray2SingboxOptions(context.Background(), link, false)
	if err != nil {
		t.Fatalf("convert: %v", err)
	}
	var wrapper option.DialerOptionsWrapper
	if len(options.Outbounds) == 1 {
		wrapper = options.Outbounds[0].Options.(option.DialerOptionsWrapper)
	} else if len(options.Endpoints) == 1 {
		wrapper = options.Endpoints[0].Options.(option.DialerOptionsWrapper)
	} else {
		t.Fatalf("expected one outbound or endpoint")
	}
	return wrapper.TakeDialerOptions().FinalMask
}

func TestFinalMaskVless(t *testing.T) {
	link := "vless://25da296e-1d96-48ae-9867-4342796cd742@example.com:443?security=tls&sni=example.com&type=tcp&fm=" +
		url.QueryEscape(fragmentFinalMask) + "#fm"
	fm := finalMaskOf(t, link)
	if fm == nil || len(fm.TCP) != 2 || fm.TCP[0].Type != "fragment" || fm.TCP[1].Type != "fragment" || len(fm.UDP) != 0 {
		t.Fatalf("unexpected final mask: %+v", fm)
	}
	if !strings.Contains(string(fm.TCP[1].Settings), `"maxSplit":"11"`) {
		t.Fatalf("settings not kept: %s", fm.TCP[1].Settings)
	}

	// the converted config carries it as finalmask
	out, err := ray2sing.Ray2Singbox(context.Background(), link, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"finalmask"`) {
		t.Fatalf("finalmask missing from %s", out)
	}
}

func TestFinalMaskHysteria2UDP(t *testing.T) {
	fm := finalMaskOf(t, "hy2://pass@example.com:443?sni=example.com&fm="+
		url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"p"}}]}`)+"#hy2")
	if fm == nil || len(fm.UDP) != 1 || fm.UDP[0].Type != "salamander" {
		t.Fatalf("unexpected final mask: %+v", fm)
	}
}

func TestFinalMaskVmessJSON(t *testing.T) {
	for _, fmValue := range []string{fragmentFinalMask, `"` + strings.ReplaceAll(fragmentFinalMask, `"`, `\"`) + `"`} {
		vmess := `{"v":"2","ps":"fm","add":"example.com","port":"443","id":"25da296e-1d96-48ae-9867-4342796cd742","aid":"0","net":"tcp","tls":"tls","sni":"example.com","fm":` + fmValue + `}`
		fm := finalMaskOf(t, "vmess://"+base64.StdEncoding.EncodeToString([]byte(vmess)))
		if fm == nil || len(fm.TCP) != 2 {
			t.Fatalf("unexpected final mask for %s: %+v", fmValue, fm)
		}
	}
}

func TestFinalMaskAbsent(t *testing.T) {
	if fm := finalMaskOf(t, "vless://25da296e-1d96-48ae-9867-4342796cd742@example.com:443?security=tls&type=tcp#x"); fm != nil {
		t.Fatalf("unexpected final mask: %+v", fm)
	}
}

// fieldErrorsOf are the fields of link that could not be read; its server must be kept.
func fieldErrorsOf(t *testing.T, link string) map[string]string {
	t.Helper()
	options, err := ray2sing.Ray2SingboxOptions(context.Background(), link, false)
	if err != nil || len(options.Outbounds) != 1 {
		t.Fatalf("%s: the server is not kept: %v", link, err)
	}
	fields := map[string]string{}
	for _, field := range options.Outbounds[0].Options.(option.DialerOptionsWrapper).TakeDialerOptions().FieldErrors {
		fields[field.Field] = field.Reason
	}
	return fields
}

// An invalid fm failed the whole link; now the server is kept without it, and the field is told.
func TestFinalMaskInvalidIsTold(t *testing.T) {
	for _, fm := range []string{`{"tcp":[{"type":"nope"}]}`, `{"tcp":"nope"}`, `{not json`} {
		link := "vless://25da296e-1d96-48ae-9867-4342796cd742@example.com:443?security=tls&type=tcp&fm=" + url.QueryEscape(fm) + "#x"
		if mask := finalMaskOf(t, link); mask != nil {
			t.Errorf("invalid fm %s used: %+v", fm, mask)
		}
		if fields := fieldErrorsOf(t, link); len(fields) != 1 || fields["fm"] == "" {
			t.Errorf("invalid fm %s: %v", fm, fields)
		}
	}
}

// patterniha's merge mask, and dialMode=oob.<bytes> as an oob mask after it, next to the socket.
// The merge mask used to fail the whole link ("unknown mask type"), so the link was dropped.
// A mask that only the client needs and that can not be used is left out alone, and told: with the others gone too,
// the proxy sent the server name that a ghost next to a bad tcp-reset hides.
func TestFinalMaskBadClientMaskLeavesTheOthers(t *testing.T) {
	const (
		ghost    = `{"type":"ghost","settings":{"sni":"a.com"}}`
		fragment = `{"type":"fragment","settings":{"packets":"tlshello","length":"5-10","delay":"1"}}`
	)
	for masks, want := range map[string]string{
		`{"type":"tcp-reset","settings":{"method":"other"}},` + ghost:      "ghost",
		fragment + `,{"type":"Ghost","settings":{"sni":"a b"}}`:            "fragment",
		fragment + `,{"type":"decoy222","settings":{"mode":"x"}},` + ghost: "fragment ghost",
		`{"type":"ghost"}`: "",
		`{"type":"header-custom","settings":{"clients":7}},` + ghost: "",
		`{"type":"no-such-mask"},` + ghost:                           "",
		`{"type":"tcp-reset"},{"type":"tcp-reset"},` + ghost:         "",
	} {
		link := "vless://dffb7646-1656-427a-8187-9c056a6a5fd5@1.2.3.4:443?security=tls&sni=example.com&fm=" + url.QueryEscape(`{"tcp":[`+masks+`]}`) + "#x"
		options, err := ray2sing.Ray2SingboxOptions(context.Background(), link, false)
		if err != nil {
			t.Fatal(err)
		}
		dialer := options.Outbounds[0].Options.(option.DialerOptionsWrapper).TakeDialerOptions()
		var types []string
		if dialer.FinalMask != nil {
			for _, mask := range dialer.FinalMask.TCP {
				types = append(types, mask.Type)
			}
		}
		if got := strings.Join(types, " "); got != want {
			t.Errorf("%s: masks %q, want %q", masks, got, want)
		}
		if len(dialer.FieldErrors) != 1 {
			t.Errorf("%s: errors %v", masks, dialer.FieldErrors)
		}
	}
}

func TestFinalMaskMergeAndDialModeOOB(t *testing.T) {
	fm := url.QueryEscape(`{"tcp": [{"type": "merge", "settings": {"times": 100, "delayMs": 30, "maxBytes": 16384}}]}`)
	link := "vless://dffb7646-1656-427a-8187-9c056a6a5fd5@[2a06:98c1:3101::6812:202f]:443?encryption=none&security=tls&type=ws&host=example.com&path=%2Fws&sni=example.com&fp=hellochrome_120&fm=" + fm + "&dialMode=oob.0&packetEncoding=xudp#oob"
	mask := finalMaskOf(t, link)
	if mask == nil || len(mask.TCP) != 2 || mask.TCP[0].Type != "merge" || mask.TCP[1].Type != "oob" || string(mask.TCP[1].Settings) != `{"bytes":[0]}` {
		t.Fatalf("finalmask: %+v", mask)
	}

	// dialMode alone, with several bytes
	mask = finalMaskOf(t, "vless://dffb7646-1656-427a-8187-9c056a6a5fd5@1.2.3.4:443?security=tls&sni=example.com&dialMode=oob.0,32,65#oob")
	if mask == nil || len(mask.TCP) != 1 || string(mask.TCP[0].Settings) != `{"bytes":[0,32,65]}` {
		t.Fatalf("finalmask: %+v", mask)
	}

	for _, mode := range []string{"oob.", "oob.256", "tfo"} {
		if fields := fieldErrorsOf(t, "vless://dffb7646-1656-427a-8187-9c056a6a5fd5@1.2.3.4:443?security=tls&dialMode="+mode+"#x"); len(fields) != 1 || fields["dialMode"] == "" {
			t.Errorf("dialMode=%s: %v", mode, fields)
		}
	}
}

// A mirage mask in fm= is kept, and a bad layout is told like any bad mask.
func TestFinalMaskMirage(t *testing.T) {
	fm := finalMaskOf(t, "vless://25da296e-1d96-48ae-9867-4342796cd742@example.com:443?security=reality&sni=example.com&type=tcp&fm="+
		url.QueryEscape(`{"tcp":[{"type":"mirage","settings":{"offset":4,"layout":"single"}}]}`)+"#mirage")
	if fm == nil || len(fm.TCP) != 1 || fm.TCP[0].Type != "mirage" ||
		!strings.Contains(string(fm.TCP[0].Settings), `"layout":"single"`) {
		t.Fatalf("unexpected final mask: %+v", fm)
	}
	if fields := fieldErrorsOf(t, "vless://25da296e-1d96-48ae-9867-4342796cd742@example.com:443?security=tls&type=tcp&fm="+
		url.QueryEscape(`{"tcp":[{"type":"mirage","settings":{"layout":"both"}}]}`)+"#x"); fields["fm"] == "" {
		t.Fatal("a bad mirage layout is not told")
	}
}

// patterniha's Decoy222 dialMode is the decoy222 mask next to the socket; such links were left out
// ("dialMode: unsupported mode decoy222.auto.chatgpt.com").
func TestFinalMaskDialModeDecoy222(t *testing.T) {
	const link = "vless://dffb7646-1656-427a-8187-9c056a6a5fd5@1.2.3.4:443?security=tls&sni=example.com&fp=chrome&dialMode="
	for mode, want := range map[string]string{
		"Decoy222.auto.chatgpt.com":          `{"mode":"auto.chatgpt.com"}`,
		"Decoy222.chatgpt.com":               `{"mode":"chatgpt.com"}`,
		"Decoy222.swap.17.ChatGPT.com":       `{"mode":"swap.17.chatgpt.com"}`,
		"Decoy222.embed.chatgpt.com":         `{"mode":"embed.chatgpt.com"}`,
		"decoy222.fullhello.md5.chatgpt.com": `{"mode":"fullhello.md5.chatgpt.com"}`,
	} {
		mask := finalMaskOf(t, link+mode+"#decoy")
		if mask == nil || len(mask.TCP) != 1 || mask.TCP[0].Type != "decoy222" || string(mask.TCP[0].Settings) != want {
			t.Errorf("%s: %+v", mode, mask)
		}
	}
	for _, mode := range []string{"Decoy222", "Decoy222.auto", "Decoy222.0.chatgpt.com", "Decoy222.auto.a.com%3Boob.0"} {
		if fields := fieldErrorsOf(t, link+mode+"#x"); len(fields) != 1 || fields["dialMode"] == "" {
			t.Errorf("dialMode=%s: %v", mode, fields)
		}
	}
}

// The decoy222 mask can not run with TCP Fast Open: a link with both was read, and never connected.
func TestFinalMaskDecoy222TurnsTFOOff(t *testing.T) {
	for query, want := range map[string]bool{
		"&tfo=1": true,
		"&tfo=1&dialMode=Decoy222.auto.chatgpt.com":                                                            false,
		"&tfo=1&fm=" + url.QueryEscape(`{"tcp":[{"type":"decoy222","settings":{"mode":"auto.chatgpt.com"}}]}`): false,
		"&tfo=1&fm=" + url.QueryEscape(`{"tcp":[{"type":"ghost","settings":{"sni":"a.com"}}]}`):                false,
		"&tfo=1&fm=" + url.QueryEscape(`{"tcp":[{"type":"tcp-reset"}]}`):                                       false,
	} {
		options, err := ray2sing.Ray2SingboxOptions(context.Background(), "vless://dffb7646-1656-427a-8187-9c056a6a5fd5@1.2.3.4:443?security=tls&sni=example.com&fp=chrome"+query+"#x", false)
		if err != nil {
			t.Fatal(err)
		}
		if got := options.Outbounds[0].Options.(option.DialerOptionsWrapper).TakeDialerOptions().TCPFastOpen; got != want {
			t.Errorf("%s: tcp_fast_open %v", query, got)
		}
	}
}
