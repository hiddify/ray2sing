package ray2sing

import (
	"net/url"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// pqv is the server's ML-DSA-65 key in Xray's links, and mldsa65Verify in its extra.
func TestH_RealityMldsa65Link(t *testing.T) {
	extra := url.QueryEscape(`{"downloadSettings":{"address":"5.6.7.8","port":443,"network":"xhttp","security":"reality","realitySettings":{"serverName":"d.com","publicKey":"DOWN","shortId":"02","mldsa65Verify":"DOWNKEY"}}}`)
	outbound, err := VlessSingbox("vless://9a474e04-39c3-4517-8787-32c54691d76b@1.2.3.4:443?security=reality&sni=z.com&fp=chrome&pbk=PUB&sid=01&pqv=ab%2Bc_d%3D&type=xhttp&path=%2Fp&extra=" + extra + "#name")
	require.NoError(t, err)
	options := outbound.Options.(*option.VLESSOutboundOptions)
	require.Equal(t, "ab-c_d", options.TLS.Reality.Mldsa65Verify)
	require.Equal(t, "DOWNKEY", options.Transport.XHTTPOptions.Download.TLS.Reality.Mldsa65Verify)
}
