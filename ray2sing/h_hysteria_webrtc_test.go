package ray2sing

import (
	"testing"

	T "github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// The obfs webrtc of mihomo's and Aetheria's links. Without a password of its own the engine takes the link's.
func TestH_Hysteria2WebRTC(t *testing.T) {
	for query, password := range map[string]string{"obfs=webrtc&obfs-password=x": "x", "obfs=webrtc": "", "webrtc=1": ""} {
		out, err := Hysteria2Singbox("hysteria2://pw@192.0.2.1:3478?sni=example.com&" + query)
		require.NoError(t, err)
		require.Equal(t, &T.Hysteria2Obfs{Type: "webrtc", Password: password}, out.Options.(*T.Hysteria2OutboundOptions).Obfs)
	}
}
