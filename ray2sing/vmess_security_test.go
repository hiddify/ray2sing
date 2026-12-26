package ray2sing

import (
	"encoding/base64"
	"testing"

	T "github.com/sagernet/sing-box/option"
)

func TestVmessSecurity(t *testing.T) {
	for scy, expected := range map[string]string{
		"": "auto", "auto": "auto", "none": "auto", "zero": "auto", "Zero": "auto", "aes-128-cfb": "auto", "chacha20-ietf-poly1305": "auto",
		"aes-128-gcm": "aes-128-gcm", "CHACHA20-POLY1305": "chacha20-poly1305",
	} {
		link := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"x","add":"1.2.3.4","port":"443","id":"9a474e04-39c3-4517-8787-32c54691d76b","aid":"0","scy":"`+scy+`","net":"tcp","tls":"tls"}`))
		outbound, err := VmessSingbox(link)
		if err != nil {
			t.Fatal(scy, err)
		}
		if security := outbound.Options.(*T.VMessOutboundOptions).Security; security != expected {
			t.Errorf("scy %q became %q, want %q", scy, security, expected)
		}
	}
}
