package ray2sing

import (
	"testing"

	T "github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// The alpn of an anytls:// link was dropped.
func TestH_AnyTLSALPN(t *testing.T) {
	for query, want := range map[string][]string{
		"":                      nil,
		"&alpn=":                nil,
		"&alpn=h3":              {"h3"},
		"&alpn=h2%2C+http/1.1,": {"h2", "http/1.1"},
	} {
		out, err := AnyTLSSingbox("anytls://pass@example.com:443?sni=example.com" + query + "#n")
		require.NoError(t, err, query)
		require.Equal(t, want, []string(out.Options.(*T.AnyTLSOutboundOptions).TLS.ALPN), query)
	}
}
