package ray2sing_test

import (
	"testing"

	"github.com/hiddify/ray2sing/ray2sing"
)

func TestSocksSchemes(t *testing.T) {
	cases := []struct{ url, version string }{
		{"socks5://user:pass@1.2.3.4:1080#a", `"version": "5",`},
		{"socks5h://user:pass@1.2.3.4:1080#a", `"version": "5",`},
		{"socks4://user:pass@1.2.3.4:1080#a", `"version": "4",`},
		{"socks4a://user:pass@1.2.3.4:1080#a", `"version": "4a",`},
		{"socks5://user:pass@1.2.3.4:1080?v=4a#a", `"version": "4a",`},
		{"socks://user:pass@1.2.3.4:1080#a", ``},
	}
	for _, c := range cases {
		t.Run(c.url, func(t *testing.T) {
			ray2sing.CheckUrlAndJson(c.url, `{"outbounds": [{
				"type": "socks",
				"tag": "a § 0",
				"server": "1.2.3.4",
				"server_port": 1080,
				`+c.version+`
				"username": "user",
				"password": "pass"
			}]}`, t)
		})
	}
}
