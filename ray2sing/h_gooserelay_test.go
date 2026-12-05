package ray2sing

import (
	"context"
	"strings"
	"testing"

	T "github.com/sagernet/sing-box/option"
)

const gooseTestKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func gooseRelayOptions(t *testing.T, link string) (*T.Outbound, *T.GooseRelayOptions) {
	t.Helper()
	out, err := GooseRelaySingbox(link)
	if err != nil {
		t.Fatal(err)
	}
	if out.Type != "gooserelay" {
		t.Fatalf("type %q", out.Type)
	}
	return out, out.Options.(*T.GooseRelayOptions)
}

// The full link: the key in the user part (hex that is also valid base64), the Google front address,
// two deployments and two names.
func TestGooseRelayLink(t *testing.T) {
	out, options := gooseRelayOptions(t, "gooserelay://"+gooseTestKey+"@216.239.38.120:443?script=AKfyc1,AKfyc2&sni=www.google.com,mail.google.com#my%20goose")
	if out.Tag != "my goose" || options.TunnelKey != gooseTestKey || options.GoogleHost != "216.239.38.120:443" {
		t.Fatalf("outbound: %q %+v", out.Tag, options)
	}
	if strings.Join(options.ScriptKeys, " ") != "AKfyc1 AKfyc2" || strings.Join(options.SNI, " ") != "www.google.com mail.google.com" {
		t.Fatalf("lists: %+v", options)
	}
}

// Without a host the outbound keeps its default address; a deployment URL becomes its ID; the key
// may be a parameter; a host without a port gets 443.
func TestGooseRelayShortLink(t *testing.T) {
	_, options := gooseRelayOptions(t, "gooserelay://"+gooseTestKey+"@?script=https://script.google.com/macros/s/AKfyc1/exec")
	if options.GoogleHost != "" || len(options.SNI) != 0 || len(options.ScriptKeys) != 1 || options.ScriptKeys[0] != "AKfyc1" || options.TunnelKey != gooseTestKey {
		t.Fatalf("options: %+v", options)
	}
	_, options = gooseRelayOptions(t, "gooserelay://142.250.1.1?key="+gooseTestKey+"&script_keys=a,%20b")
	if options.GoogleHost != "142.250.1.1:443" || options.TunnelKey != gooseTestKey || strings.Join(options.ScriptKeys, " ") != "a b" {
		t.Fatalf("options: %+v", options)
	}
}

// A gooserelay:// line in a subscription becomes the outbound.
func TestGooseRelayInSubscription(t *testing.T) {
	options, err := Ray2SingboxOptions(context.Background(), "gooserelay://"+gooseTestKey+"@?script=AKfyc1#g1", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, outbound := range options.Outbounds {
		if outbound.Type == "gooserelay" && strings.HasPrefix(outbound.Tag, "g1") {
			return
		}
	}
	t.Fatalf("outbounds: %+v", options.Outbounds)
}
