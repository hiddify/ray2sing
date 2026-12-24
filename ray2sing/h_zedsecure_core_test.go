//go:build with_ikev2

package ray2sing

import (
	"context"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// requireCoreTakes creates the servers of links as the core does, after a pass through JSON. A server the
// core refuses becomes a placeholder there, and the error comes only when all of them are: one at a time.
func requireCoreTakes(t *testing.T, link string) {
	t.Helper()
	ctx := include.Context(context.Background())
	converted, err := Ray2SingboxOptions(ctx, link, false)
	require.NoError(t, err)
	content, err := converted.MarshalJSONContext(ctx)
	require.NoError(t, err)
	var options option.Options
	require.NoError(t, options.UnmarshalJSONContext(ctx, content))
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	instance.Close()
}

func TestH_CoreTakesSSH(t *testing.T) {
	requireCoreTakes(t, "ssh://tun,pass,@192.0.2.1:8022#a")
	requireCoreTakes(t, "ssh://tun:pass@192.0.2.1:8022#a")
}

func TestH_CoreTakesZedSecure(t *testing.T) {
	requireCoreTakes(t, zedLink(zedIKEv2))
	requireCoreTakes(t, zedLink(`{"server":"192.0.2.1","authType":"psk","psk":"k"}`))
	for _, proposal := range []string{
		"aes256gcm16-sha256-modp2048", "aes256gcm16-modp2048", "aes128gcm128-sha-ecp256", "aes256-sha2_256",
		"chacha20poly1305-prfsha256-x25519", "aes256-sha256-modp2048, aes128 sha1 modp1024!",
	} {
		requireCoreTakes(t, zedLink(`{"server":"192.0.2.1","username":"a","password":"b","ikeProposal":"`+proposal+`"}`))
	}
}
