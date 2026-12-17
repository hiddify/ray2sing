package ray2sing

import (
	"context"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

func TestH_SSTPLink(t *testing.T) {
	options, err := Ray2SingboxOptions(context.Background(), "sstp://alice:s3cret@vpn.example.com:8443?sni=front.example.org&insecure=1&auth=MSCHAPv2,mschap&mppe=1&host=vpn.example.com#Office", false)
	require.NoError(t, err)
	require.Len(t, options.Endpoints, 1)
	endpoint := options.Endpoints[0]
	require.Equal(t, C.TypeSSTPClient, endpoint.Type)
	require.Equal(t, "Office § 0", endpoint.Tag)
	opts, ok := endpoint.Options.(*T.SSTPClientEndpointOptions)
	require.True(t, ok)
	require.Equal(t, "vpn.example.com", opts.Server)
	require.EqualValues(t, 8443, opts.ServerPort)
	require.Equal(t, "alice", opts.Username)
	require.Equal(t, "s3cret", opts.Password)
	require.Equal(t, "vpn.example.com", opts.Host)
	require.True(t, opts.MPPE)
	require.Equal(t, []string{"mschapv2", "mschap"}, []string(opts.AuthMethods))
	require.NotNil(t, opts.TLS)
	require.True(t, opts.TLS.Enabled, "SSTP always runs inside TLS")
	require.True(t, opts.TLS.Insecure)
	require.Equal(t, "front.example.org", opts.TLS.ServerName)
}

func TestH_SSTPLinkDefaults(t *testing.T) {
	options, err := Ray2SingboxOptions(context.Background(), "sstp://bob:pw@vpn.example.com", false)
	require.NoError(t, err)
	require.Len(t, options.Endpoints, 1)
	opts := options.Endpoints[0].Options.(*T.SSTPClientEndpointOptions)
	require.EqualValues(t, 443, opts.ServerPort)
	require.Equal(t, "vpn.example.com", opts.TLS.ServerName, "the server address when there is no sni")
	require.False(t, opts.TLS.Insecure)
	require.Equal(t, "vpn.example.com § 0", options.Endpoints[0].Tag, "named after its server")
}
