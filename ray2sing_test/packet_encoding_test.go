package ray2sing_test

import (
	"strings"
	"testing"

	"github.com/hiddify/ray2sing/ray2sing"
)

func TestVlessPacketEncoding(t *testing.T) {
	cases := map[string]string{
		"none":   `"packet_encoding":""`,
		"packet": `"packet_encoding":"packetaddr"`,
		"xudp":   `"packet_encoding":"xudp"`,
	}
	for in, want := range cases {
		url := "vless://25da296e-1d96-48ae-9867-4342796cd742@172.67.149.95:443?encryption=none&security=none&type=tcp&packetEncoding=" + in + "#a"
		out, err := ray2sing.Ray2Singbox(t.Context(), url, false)
		if err != nil {
			t.Fatal(in, err)
		}
		if !strings.Contains(string(out), want) {
			t.Errorf("packetEncoding=%s: want %s in %s", in, want, out)
		}
	}
}
