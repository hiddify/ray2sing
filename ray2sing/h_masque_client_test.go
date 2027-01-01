package ray2sing

import (
	"testing"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
)

func TestMasqueClientLink(t *testing.T) {
	out, endpoint, err := MasqueLinkSingbox("masque://[2001:db8::1]:8443?protocol=connect-ip&user=me&pass=a%26b%2Fc&path=%2Fm&host=front.example&version=2&alpn=h2#x")
	if err != nil || out != nil {
		t.Fatal(out, err)
	}
	options := endpoint.Options.(*T.MASQUEClientEndpointOptions)
	if endpoint.Type != C.TypeMASQUEClient || options.Server != "2001:db8::1" || options.ServerPort != 8443 || options.Username != "me" || options.Password != "a&b/c" ||
		options.Path != "/m" || options.Version != 2 || options.Headers.Build().Get("Host") != "front.example" || options.TLS.ServerName != "2001:db8::1" {
		t.Errorf("%+v %+v", options, options.TLS)
	}
}
