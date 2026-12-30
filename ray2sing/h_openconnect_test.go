package ray2sing

import (
	"context"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

func openConnectLink(t *testing.T, link string) (string, *T.OpenConnectEndpointOptions) {
	options, err := Ray2SingboxOptions(context.Background(), link, false)
	require.NoError(t, err)
	require.Len(t, options.Endpoints, 1)
	require.Equal(t, C.TypeOpenConnect, options.Endpoints[0].Type)
	return options.Endpoints[0].Tag, options.Endpoints[0].Options.(*T.OpenConnectEndpointOptions)
}

func TestH_OpenConnectLink(t *testing.T) {
	tag, opts := openConnectLink(t, "openconnect://alice:p%40ss%3Aw%2Frd@vpn.example.com:8443?flavor=Fortinet&group=Staff%20EU&sni=front.example.org&insecure=1&no_udp=1&pin=pin-sha256:ab+cd/ef=#Office")
	require.Equal(t, "Office § 0", tag)
	require.Equal(t, "vpn.example.com:8443", opts.Server)
	require.Equal(t, "fortinet", opts.Flavor)
	require.Equal(t, "alice", opts.Username)
	require.Equal(t, "p@ss:w/rd", opts.Password)
	require.Equal(t, "Staff EU", opts.AuthGroup)
	require.Equal(t, "front.example.org", opts.TLS.ServerName)
	require.True(t, opts.TLS.Insecure)
	require.True(t, opts.NoUDP)
	require.Equal(t, []string{"pin-sha256:ab+cd/ef="}, []string(opts.TLS.PeerFingerprint))
}

func TestH_OpenConnectLinkDefaults(t *testing.T) {
	tag, opts := openConnectLink(t, "openconnect://vpn.example.com")
	require.Equal(t, "vpn.example.com § 0", tag, "named after its server")
	require.Equal(t, "vpn.example.com:443", opts.Server)
	require.Equal(t, "anyconnect", opts.Flavor)
	require.Empty(t, opts.Username, "the app asks for it")
	require.False(t, opts.TLS.Insecure)
	require.False(t, opts.NoUDP)
	require.Empty(t, opts.TLS.ServerName, "the client takes the server's")

	_, opts = openConnectLink(t, "openconnect://bob:pw@[2001:db8::1]:444/gateway?protocol=globalprotect")
	require.Equal(t, "https://[2001:db8::1]:444/gateway", opts.Server, "with the path of the server")
	require.Equal(t, "gp", opts.Flavor)
}

func TestH_OpenConnectLinkUnknownFlavor(t *testing.T) {
	_, err := OpenConnectSingbox("openconnect://bob:pw@vpn.example.com?flavor=l2tp")
	require.ErrorContains(t, err, "unknown flavor: l2tp")
}

func TestH_OpenConnectLinkCamouflage(t *testing.T) {
	for link, secret := range map[string]string{
		"openconnect://a:b@vpn.example.com?secret=MySecret":         "MySecret",
		"openconnect://a:b@vpn.example.com?secret=a%2Bb%40C%26d%3D": "a+b@C&d=",
		"openconnect://a:b@vpn.example.com?secret=a+b":              "a+b",
		"openconnect://a:b@vpn.example.com?camouflage_secret=Other": "Other",
		"openconnect://a:b@vpn.example.com?flavor=ocserv&secret=x":  "x",
		"openconnect://a:b@vpn.example.com?flavor=gp&secret=x":      "",
		"openconnect://a:b@vpn.example.com":                         "",
	} {
		_, opts := openConnectLink(t, link)
		require.Equal(t, secret, opts.CamouflageSecret, link)
		require.Equal(t, "vpn.example.com:443", opts.Server, "the secret is not in the address")
	}
}

func TestH_OpenConnectLinkBaseMTU(t *testing.T) {
	for value, mtu := range map[string]uint32{
		"bmtu=1300": 1300, "base_mtu=1280": 1280, "bmtu=-1": 0, "bmtu=70000": 0, "bmtu=auto": 0, "bmtu=": 0, "x=1": 0,
	} {
		_, opts := openConnectLink(t, "openconnect://a:b@vpn.example.com?"+value)
		require.Equal(t, mtu, opts.BaseMTU, value)
	}
}
