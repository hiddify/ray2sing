package ray2sing

import (
	"net/url"
	"testing"

	T "github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// Newer Xray versions call REALITY's publicKey "password": the xhttp download leg reads both names,
// and the rest of such an extra too (empty and numeric xmux values).
func TestRealityPasswordXHTTPDownload(t *testing.T) {
	for _, test := range []struct{ name, key, want string }{
		{"new name", `"password":"NEWKEY"`, "NEWKEY"},
		{"old name", `"publicKey":"OLDKEY"`, "OLDKEY"},
		{"both, as Xray", `"password":"NEWKEY","publicKey":"OLDKEY"`, "NEWKEY"},
		{"empty new name", `"password":"","publicKey":"OLDKEY"`, "OLDKEY"},
	} {
		t.Run(test.name, func(t *testing.T) {
			extra := `{"downloadSettings":{"address":"192.0.2.2","network":"xhttp","port":443,"realitySettings":{"fingerprint":"chrome",` + test.key +
				`,"serverName":"d.example","shortId":"01ab"},"security":"reality","xhttpSettings":{"headers":{},"host":"","path":"/down","xPaddingBytes":"100-1000"}},` +
				`"mode":"auto","scMaxEachPostBytes":"65536-73728","scMinPostsIntervalMs":"20-40","xPaddingBytes":"100-1000",` +
				`"xmux":{"cMaxReuseTimes":0,"hKeepAlivePeriod":30,"hMaxRequestTimes":"3-4","hMaxReusableSecs":"600-1800","maxConcurrency":"","maxConnections":"5-6"}}`
			out, err := VlessSingbox("vless://1346ffc3-0000-4000-8000-000000000000@192.0.2.1:443?encryption=none&security=reality&sni=u.example&fp=chrome&pbk=UPKEY&sid=01&type=xhttp&mode=auto&path=%2Fup&extra=" + url.QueryEscape(extra) + "#name")
			require.NoError(t, err)
			options := out.Options.(*T.VLESSOutboundOptions)
			require.Equal(t, "UPKEY", options.TLS.Reality.PublicKey)
			xhttp := options.Transport.XHTTPOptions
			require.NotNil(t, xhttp.Xmux)
			require.EqualValues(t, 6, xhttp.Xmux.MaxConnections.To)
			download := xhttp.Download
			require.NotNil(t, download)
			require.Equal(t, "/down", download.Path)
			require.Equal(t, test.want, download.TLS.Reality.PublicKey)
			require.Equal(t, "01ab", download.TLS.Reality.ShortID)
		})
	}
}
