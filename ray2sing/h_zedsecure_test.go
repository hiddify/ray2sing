package ray2sing

import (
	"context"
	"encoding/base64"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

func zedLink(settings string) string {
	return "zedsecure://" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"n":"Türkiye IKEv2","s":{"kind":"ikev2","settings":`+settings+`},"m":[]}`))
}

const zedIKEv2 = `{"server":"vpn.example.com","remoteId":"vpn.example.com","localId":"CN=alice","authType":"eap_mschapv2",` +
	`"username":"alice","password":"s3cret","psk":"","caCertPem":"","userCertAlias":"","ikeProposal":"aes256-sha256-modp2048",` +
	`"espProposal":"aes256gcm16, aes256-sha256!","mtu":1280}`

func TestH_ZedSecureIKEv2(t *testing.T) {
	options, err := Ray2SingboxOptions(context.Background(), zedLink(zedIKEv2), false)
	require.NoError(t, err)
	require.Len(t, options.Endpoints, 1)
	endpoint := options.Endpoints[0]
	require.Equal(t, C.TypeIKEv2Client, endpoint.Type)
	require.Equal(t, "Türkiye IKEv2 § 0", endpoint.Tag)
	ikev2 := endpoint.Options.(*T.IKEv2ClientEndpointOptions)
	require.Equal(t, "vpn.example.com", ikev2.Server)
	require.Equal(t, "vpn.example.com", ikev2.RemoteID)
	require.Equal(t, "dn:CN=alice", ikev2.LocalID)
	require.Equal(t, "alice", ikev2.Username)
	require.Equal(t, "s3cret", ikev2.Password)
	require.Empty(t, ikev2.PreSharedKey)
	require.Empty(t, ikev2.Certificate)
	require.EqualValues(t, []string{"aes256-sha256-modp2048"}, ikev2.IKEProposals)
	require.EqualValues(t, []string{"aes256gcm16", "aes256-sha256"}, ikev2.ESPProposals)
	require.EqualValues(t, 1280, ikev2.MTU)
}

// A subscription with links of several kinds gives all that can be read, whatever the base64 is written like.
func TestH_ZedSecureInSubscription(t *testing.T) {
	std := "zedsecure://" + base64.StdEncoding.EncodeToString([]byte(`{"n":"","s":{"kind":"ikev2","settings":{"server":"192.0.2.1","authType":"psk","psk":"k?>"}}}`)) + "#My%20PSK"
	input := "ssh://tun,pass,@ssh.example.com:8022#ssh\n" + zedLink(zedIKEv2) + "\n" + std +
		"\nrdxwg://wg.example.com:8447?ep=wg.example.com:44380#Gaming\n" +
		"trojan://pw@tr.example.com:443#tr"
	for _, text := range []string{input, base64.StdEncoding.EncodeToString([]byte(input))} {
		options, skipped, err := Ray2SingboxOptionsReport(context.Background(), text, false)
		require.NoError(t, err)
		require.Len(t, options.Outbounds, 2)
		require.Len(t, options.Endpoints, 2)
		require.Equal(t, "My PSK § 2", options.Endpoints[1].Tag)
		require.Equal(t, "k?>", options.Endpoints[1].Options.(*T.IKEv2ClientEndpointOptions).PreSharedKey)
		require.Equal(t, 1, skipped.Count)
		require.Equal(t, "not supported: rdxwg://", skipped.FirstReason)
	}
}

func TestH_ZedSecureRefused(t *testing.T) {
	for link, reason := range map[string]string{
		"zedsecure://!!!!": "not base64",
		"zedsecure://" + base64.RawURLEncoding.EncodeToString([]byte("hello, world")):           "not valid JSON",
		"zedsecure://" + base64.RawURLEncoding.EncodeToString([]byte(`{"s":{"kind":"tor"}}`)):   `only ikev2 is supported, not "tor"`,
		"zedsecure://" + base64.RawURLEncoding.EncodeToString([]byte(`{"s":{"kind":"ikev2"}}`)): "settings are not valid",
		zedLink(`{"username":"a","password":"b"}`):                                              "the server is missing",
		zedLink(`{"server":"a.example"}`):                                                       "password is missing",
		zedLink(`{"server":"a.example","username":"a","password":"zsx:AAAA"}`):                  "encrypted for the ZedSecure app",
		zedLink(`{"server":"a.example","authType":"psk"}`):                                      "pre-shared key is missing",
		zedLink(`{"server":"a.example","authType":"certificate","userCertAlias":"mine"}`):       "key store of another device",
		zedLink(`{"server":"a.example","authType":"kerberos"}`):                                 `"kerberos" is not supported`,
	} {
		_, err := ZedSecureSingbox(link)
		require.ErrorContains(t, err, reason)
	}
}
