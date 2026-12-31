package ray2sing

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	T "github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

func wrapLines(text string, width int, newline string) string {
	var wrapped strings.Builder
	for len(text) > width {
		wrapped.WriteString(text[:width] + newline)
		text = text[width:]
	}
	return wrapped.String() + text
}

// The padding was counted with the line breaks, so a text wrapped into lines could not be read.
func TestH_WrappedBase64Subscription(t *testing.T) {
	for count := 1; count <= 9; count++ {
		var links []string
		for i := range count {
			links = append(links, fmt.Sprintf("vless://6f9d4a9e-2d1c-4c7e-9a7b-3b2b0b6e1c11@192.0.2.%d:443?type=tcp&security=none#n%d", i+1, i))
		}
		plain := strings.Join(links, "\n")
		for name, encoded := range map[string]string{
			"padded": base64.StdEncoding.EncodeToString([]byte(plain)), "raw": base64.RawStdEncoding.EncodeToString([]byte(plain)),
			"url": base64.RawURLEncoding.EncodeToString([]byte(plain)),
		} {
			for _, newline := range []string{"\n", "\r\n"} {
				for _, width := range []int{64, 76} {
					options, err := Ray2SingboxOptions(context.Background(), wrapLines(encoded, width, newline)+newline, false)
					require.NoError(t, err, "%s %d links, %d columns", name, count, width)
					require.Len(t, options.Outbounds, count)
				}
			}
		}
		// every link in base64 by itself, one a line
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
			var lines []string
			for _, link := range links {
				lines = append(lines, encoding.EncodeToString([]byte(link)))
			}
			options, err := Ray2SingboxOptions(context.Background(), strings.Join(lines, "\n"), false)
			require.NoError(t, err)
			require.Len(t, options.Outbounds, count)
			// with a line that is none
			options, err = Ray2SingboxOptions(context.Background(), encoding.EncodeToString([]byte("#title: abc "))+"\n"+strings.Join(lines, "\n"), false)
			require.NoError(t, err)
			require.Len(t, options.Outbounds, count)
		}
	}
}

// insecure=false turned the check of the certificate off.
func TestH_HTTPProxyInsecure(t *testing.T) {
	for query, want := range map[string]bool{
		"insecure=false": false, "insecure=no": false, "insecure=": false, "insecure=0": false, "sni=a.example": false,
		"insecure=1": true, "insecure=true": true, "allowInsecure=1": true,
	} {
		out, err := HttpsSingbox("https://u:p@192.0.2.1:443?" + query)
		require.NoError(t, err)
		require.Equal(t, want, out.Options.(*T.HTTPOutboundOptions).TLS.Insecure, query)
		out, err = HttpSingbox("phttp://u:p@192.0.2.1:443?tls=1&" + query)
		require.NoError(t, err)
		require.Equal(t, want, out.Options.(*T.HTTPOutboundOptions).TLS.Insecure, query)
	}
	out, err := HttpSingbox("phttp://192.0.2.1:80?allowInsecure=1")
	require.NoError(t, err)
	require.Nil(t, out.Options.(*T.HTTPOutboundOptions).TLS)
}

// allowInsecure of a vmess JSON was not found.
func TestH_VmessAllowInsecure(t *testing.T) {
	for field, want := range map[string]bool{
		`"allowInsecure":true`: true, `"allowInsecure":"1"`: true, `"allowInsecure":false`: false, `"insecure":"1"`: true,
		`"insecure":"0","allowInsecure":true`: false,
	} {
		out, err := VmessSingbox("vmess://" + base64.StdEncoding.EncodeToString([]byte(
			`{"v":"2","add":"192.0.2.1","port":"443","id":"6f9d4a9e-2d1c-4c7e-9a7b-3b2b0b6e1c11","net":"tcp","tls":"tls",`+field+`}`)))
		require.NoError(t, err)
		require.Equal(t, want, out.Options.(*T.VMessOutboundOptions).TLS.Insecure, field)
	}
}

// An anytls link with REALITY became plain TLS.
func TestH_AnyTLSReality(t *testing.T) {
	out, err := AnyTLSSingbox("anytls://pw@192.0.2.1:443?security=reality&sni=www.example.com&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=ab#n")
	require.NoError(t, err)
	tls := out.Options.(*T.AnyTLSOutboundOptions).TLS
	require.True(t, tls.Reality != nil && tls.Reality.Enabled)
	require.Equal(t, "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc", tls.Reality.PublicKey)
	require.Equal(t, "ab", tls.Reality.ShortID)
	require.Equal(t, "chrome", tls.UTLS.Fingerprint)

	out, err = AnyTLSSingbox("anytls://pw@a.example:443?peer=b.example&fp=firefox&insecure=1&ech=1&pcs=" + strings.Repeat("ab", 32) + "#n")
	require.NoError(t, err)
	tls = out.Options.(*T.AnyTLSOutboundOptions).TLS
	require.Nil(t, tls.Reality)
	require.Equal(t, "b.example", tls.ServerName)
	require.Equal(t, "firefox", tls.UTLS.Fingerprint)
	require.True(t, tls.Insecure && tls.ECH != nil && len(tls.CertificateSHA256) == 1)

	out, err = AnyTLSSingbox("anytls://pw@a.example:443")
	require.NoError(t, err)
	tls = out.Options.(*T.AnyTLSOutboundOptions).TLS
	require.True(t, tls.Enabled && !tls.Insecure && tls.UTLS == nil)
	require.Equal(t, "a.example", tls.ServerName)
}

// Every [Peer] wrote into the same one.
func TestH_WireGuardConfWithPeers(t *testing.T) {
	conf := "[Interface]\nPrivateKey = a2V5\nAddress = 10.0.0.2/32\n%s\n[Peer]\nPublicKey = b25l\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n\n[Peer]\nPublicKey = dHdv\nPresharedKey = cHNr\nAllowedIPs = 10.9.0.0/24\n"
	endpoint, err := AWGSingboxTxt(fmt.Sprintf(conf, ""))
	require.NoError(t, err)
	peers := endpoint.Options.(*T.WireGuardEndpointOptions).Peers
	require.Len(t, peers, 2)
	require.Equal(t, []string{"b25l", "192.0.2.1", "", "0.0.0.0/0"}, []string{peers[0].PublicKey, peers[0].Address, peers[0].PreSharedKey, peers[0].AllowedIPs[0].String()})
	require.Equal(t, []string{"dHdv", "", "cHNr", "10.9.0.0/24"}, []string{peers[1].PublicKey, peers[1].Address, peers[1].PreSharedKey, peers[1].AllowedIPs[0].String()})

	endpoint, err = AWGSingboxTxt(fmt.Sprintf(conf, "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 20\n"))
	require.NoError(t, err)
	require.Len(t, endpoint.Options.(*T.AwgEndpointOptions).Peers, 2)

	// no addresses at all are all of them, for the peer that is a server
	endpoint, err = AWGSingboxTxt("[Interface]\nPrivateKey = a2V5\n[Peer]\nPublicKey = b25l\n[Peer]\nPublicKey = dHdv\nEndpoint = 192.0.2.1:1\n")
	require.NoError(t, err)
	peers = endpoint.Options.(*T.WireGuardEndpointOptions).Peers
	require.Len(t, peers, 1)
	require.Equal(t, "dHdv", peers[0].PublicKey)
	require.Len(t, peers[0].AllowedIPs, 2)
}

// wg reads the keys in any case; here one in other capitals was skipped.
func TestH_WireGuardConfKeysInAnyCase(t *testing.T) {
	endpoint, err := AWGSingboxTxt("[interface]\nprivatekey = a2V5\nADDRESS = 10.0.0.2/32\nMtu = 1300\n[PEER]\npublicKey = b25l\nPreSharedKey = cHNr\nendPoint = 192.0.2.1:51820\nAllowedIps = 0.0.0.0/0\nPersistentKeepAlive = 25\n")
	require.NoError(t, err)
	options := endpoint.Options.(*T.WireGuardEndpointOptions)
	require.Equal(t, "a2V5", options.PrivateKey)
	require.EqualValues(t, 1300, options.MTU)
	require.Len(t, options.Address, 1)
	require.Equal(t, "cHNr", options.Peers[0].PreSharedKey)
	require.EqualValues(t, 25, options.Peers[0].PersistentKeepaliveInterval)
}

// A server that never answers, or never ends, held up the whole import.
func TestH_SSConfIsBounded(t *testing.T) {
	stop := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good":
			io.WriteString(w, `{"server":"192.0.2.1","server_port":"443","method":"chacha20-ietf-poly1305","password":"p"}`)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"server":"192.0.2.1","server_port":"443","method":"chacha20-ietf-poly1305","password":"p"}`)
		case "/endless":
			for chunk := make([]byte, 64<<10); ; {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		default:
			select {
			case <-stop:
			case <-r.Context().Done():
			}
		}
	}))
	defer server.Close()
	defer close(stop)
	oldTransport, oldTimeout, oldTotal := http.DefaultClient.Transport, ssconfTimeout, ssconfTotalTimeout
	http.DefaultClient.Transport = server.Client().Transport
	defer func() {
		http.DefaultClient.Transport, ssconfTimeout, ssconfTotalTimeout = oldTransport, oldTimeout, oldTotal
	}()
	link := "ssconf://" + strings.TrimPrefix(server.URL, "https://")

	options, err := Ray2SingboxOptions(context.Background(), link+"/good#n", false)
	require.NoError(t, err)
	require.Equal(t, "192.0.2.1", options.Outbounds[0].Options.(*T.ShadowsocksOutboundOptions).Server)
	for _, path := range []string{"/missing", "/endless"} {
		_, err = Ray2SingboxOptions(context.Background(), link+path, false)
		require.Error(t, err, path)
	}
	ssconfTimeout = 50 * time.Millisecond
	_, err = Ray2SingboxOptions(context.Background(), link+"/silent", false)
	require.Error(t, err)
	// all of them together, and the caller's own end
	ssconfTimeout, ssconfTotalTimeout = time.Hour, 50*time.Millisecond
	_, err = Ray2SingboxOptions(context.Background(), strings.Repeat(link+"/silent\n", 20), false)
	require.Error(t, err)
	ssconfTotalTimeout = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = Ray2SingboxOptions(ctx, link+"/silent", false)
	require.Error(t, err)
}

func TestH_OvpnBlockEnd(t *testing.T) {
	for line, want := range map[string]int{
		"</ca>": 0, "abc</ CA >": 3, "</</ca>": 2, "a>b</ca>x": 3, "</key></ca>": 6, "</ca": -1, "ca>": -1, "": -1, "</ca</x>": -1,
	} {
		require.Equal(t, want, ovpnBlockEnd(line, "ca"), line)
	}
}

// The time grew with the square of the length: minutes for a few MB. The length here took over two minutes.
func TestH_LongLinksAreReadInLinearTime(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = ParseOVPN("client\nremote 192.0.2.1 1194\n<ca>\n"+strings.Repeat("</", 2<<20)+"\n", "", "", "")
		_, _ = ParseOVPN("client\nremote 192.0.2.1 1194\n<ca>\n"+strings.Repeat("</", 2<<20)+">\n", "", "", "")
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("still reading")
	}
}

// Links inside links are read a few levels deep. A deeper nest is refused: read in part, it would connect
// without its other hops.
func TestH_MasqueInnerLinks(t *testing.T) {
	nest := func(depth int) string {
		link := "masque://192.0.2.1:443?key=k0"
		for i := 1; i <= depth; i++ {
			link = fmt.Sprintf("masque://192.0.2.1:443?key=k%d&inner=%s", i, url.QueryEscape(link))
		}
		return link
	}
	require.Equal(t, "masque://192.0.2.1:443?key=k0 -> masque://192.0.2.1:443?key=k1 -> masque://192.0.2.1:443?key=k2", expandInnerLinks(nest(2)))
	require.Equal(t, maxInnerLinks, strings.Count(expandInnerLinks(nest(maxInnerLinks)), " -> "))
	deep := nest(maxInnerLinks + 1)
	require.Equal(t, deep, expandInnerLinks(deep))
	_, _, err := MasqueLinkSingbox(deep)
	require.ErrorContains(t, err, "inner links")
}

// XDRIVE's local service wrote files into any folder a link named.
func TestH_XDriveLinkWritesNoFiles(t *testing.T) {
	link := func(settings string) string {
		return "vless://6f9d4a9e-2d1c-4c7e-9a7b-3b2b0b6e1c11@192.0.2.1:443?type=xdrive&xdrive=" + url.QueryEscape(settings)
	}
	_, err := VlessSingbox(link(`{"service":"local","remoteFolder":"/some/folder"}`))
	require.ErrorContains(t, err, "local is refused")
	out, err := VlessSingbox(link(`{"service":"s3","remoteFolder":"folder","s3":{"bucket":"b"}}`))
	require.NoError(t, err)
	require.Equal(t, "folder", out.Options.(*T.VLESSOutboundOptions).Transport.XDriveOptions.RemoteFolder)

	out, err = VlessSingbox(link(`{"service":"db","endpoint":"mysql://db.example.org/base/objects","secrets":["user","password"],"db":{"maxOpenConns":2}}`))
	require.NoError(t, err)
	xdrive := out.Options.(*T.VLESSOutboundOptions).Transport.XDriveOptions
	require.Equal(t, "mysql://db.example.org/base/objects", xdrive.Endpoint)
	require.EqualValues(t, 2, xdrive.DB.MaxOpenConns)
}
