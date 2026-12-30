package ray2sing_test

import (
	"encoding/base64"
	"strings"
	"testing"
)

const muxKeys = "&muxtype=h2mux&muxmaxc=4&mux=4&muxsmax=0&muxpad=True&muxup=100&muxdown=100"

// Hiddify Manager's XHTTP links carry the mux keys together with core=xray. An Xray server has no sing-box
// multiplex, so nothing passed. hiddify-app#3100
func TestMuxNotForXrayServer(t *testing.T) {
	const query = "?hiddify=1&sni=example.com&type=xhttp&alpn=h2" + muxKeys +
		"&path=%2Fx&host=example.com&encryption=none&fp=chrome&core=xray&extra=%7B%22headers%22%3A%7B%7D%7D&headerType=none&allowInsecure=true&insecure=true&security=tls#t"
	vmess := `{"v":"2","ps":"t","add":"example.com","port":"443","id":"bf000d23-0752-40b4-affe-68f7707a9661","aid":"0","net":"xhttp","path":"/x","host":"example.com","tls":"tls","sni":"example.com","core":"xray","muxtype":"h2mux","mux":4,"muxmaxc":4,"muxsmax":0,"muxpad":true}`
	for name, link := range map[string]string{
		"vless":  "vless://bf000d23-0752-40b4-affe-68f7707a9661@example.com:443" + query,
		"trojan": "trojan://password@example.com:443" + query,
		"vmess":  "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmess)),
	} {
		t.Run(name, func(t *testing.T) {
			got := convert(t, link)
			wantAll(t, got, `"type":"xhttp"`, `"tls":{"enabled":true`)
			if strings.Contains(got, "multiplex") {
				t.Fatalf("multiplex for an Xray server: %s", got)
			}
		})
	}
}

// Without core=xray the mux keys count, and Python's True is true: a server with padding refuses a client without it.
func TestMuxForSingboxServer(t *testing.T) {
	got := convert(t, "vless://bf000d23-0752-40b4-affe-68f7707a9661@example.com:443?hiddify=1&sni=example.com&type=ws&path=%2Fx&security=tls"+muxKeys+"#t")
	wantAll(t, got, `"multiplex":{"enabled":true,"protocol":"h2mux","max_connections":4,"min_streams":4,"padding":true`, `"up_mbps":100`)
}
