package ray2sing

import (
	"errors"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

// openConnectFlavors are the servers the client speaks to, by the names links and other clients use.
var openConnectFlavors = map[string]string{
	"":              "anyconnect",
	"anyconnect":    "anyconnect",
	"cisco":         "anyconnect",
	"ocserv":        "anyconnect",
	"gp":            "gp",
	"globalprotect": "gp",
	"fortinet":      "fortinet",
	"f5":            "f5",
	"pulse":         "pulse",
	"nc":            "nc",
}

// OpenConnectSingbox reads an openconnect:// link into an openconnect endpoint:
//
//	openconnect://<user>:<password>@<server>:<port>/<path>?flavor=anyconnect&group=<name>&sni=<name>&insecure=1&pin=<pin>&no_udp=1&secret=<camouflage secret>&bmtu=1300#<name>
//
// The port is 443 when left out. flavor (or protocol) is the kind of server: anyconnect (the
// default, also ocserv), gp, fortinet, f5, pulse or nc. group is the login group the server lists,
// sni another TLS server name than the server's, insecure=1 skips the check of the server
// certificate, pin lists the certificates to trust instead (pin-sha256:<base64>, as OpenConnect's
// --servercert), and no_udp=1 keeps the tunnel in TCP. path is for the servers that need one.
// secret (or camouflage_secret) is the camouflage_secret of an ocserv, which other flavors do not
// have, and bmtu (or base_mtu) the MTU of the network under the tunnel.
func OpenConnectSingbox(link string) (*T.Endpoint, error) {
	u, err := ParseUrl(link, 443)
	if err != nil {
		return nil, err
	}
	if u.Hostname == "" {
		return nil, errors.New("openconnect link: the server is missing")
	}
	decoded := u.Params
	name := strings.ToLower(strings.TrimSpace(getOneOfN(decoded, "", "flavor", "protocol")))
	flavor, known := openConnectFlavors[name]
	if !known {
		return nil, E.New("openconnect link: unknown flavor: ", name)
	}
	server := net.JoinHostPort(u.Hostname, strconv.Itoa(int(u.Port)))
	if parsed, err := parseLinkURL(link); err == nil && strings.Trim(parsed.Path, "/") != "" {
		server = (&url.URL{Scheme: "https", Host: server, Path: parsed.Path}).String()
	}
	options := &T.OpenConnectEndpointOptions{
		DialerOptions: getDialerOptions(decoded),
		Server:        server,
		Flavor:        flavor,
		Username:      u.Username,
		Password:      u.Password,
		AuthGroup:     getOneOfN(decoded, "", "group", "auth_group"),
		NoUDP:         toBool(getOneOfN(decoded, "", "no_udp"), false),
		TLS: T.OpenConnectTLSOptions{
			ServerName: strings.TrimSpace(decoded["sni"]),
			Insecure:   toBool(getOneOfN(decoded, "", "insecure", "allow_insecure"), false),
		},
	}
	if pin := strings.TrimSpace(decoded["pin"]); pin != "" {
		// a "+" of the base64 that was not escaped reads as a space
		pins := strings.Split(strings.ReplaceAll(pin, " ", "+"), ",")
		options.TLS.PeerFingerprint = badoption.Listable[string](slices.DeleteFunc(pins, func(s string) bool { return s == "" }))
	}
	if flavor == "anyconnect" {
		// the server compares it as it is, and one with a space cannot be sent: that was a "+"
		options.CamouflageSecret = strings.ReplaceAll(strings.TrimSpace(getOneOfN(decoded, "", "secret", "camouflage_secret")), " ", "+")
	}
	// a number that is no MTU is left out, as a link without it works
	if mtu, err := strconv.ParseUint(strings.TrimSpace(getOneOfN(decoded, "", "bmtu", "base_mtu")), 10, 16); err == nil {
		options.BaseMTU = uint32(mtu)
	}
	tag := u.Name
	if tag == "" {
		tag = u.Hostname
	}
	return &T.Endpoint{Type: C.TypeOpenConnect, Tag: tag, Options: options}, nil
}

// writeOpenConnectLink is the other half of OpenConnectSingbox.
func writeOpenConnectLink(out *T.Endpoint) (*shareLink, error) {
	options, err := optionsOf[T.OpenConnectEndpointOptions](out.Options)
	if err != nil {
		return nil, err
	}
	server := options.Server
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	address, err := url.Parse(server)
	if err != nil || address.Hostname() == "" {
		return nil, errors.New("its server is not an address")
	}
	link := &shareLink{scheme: "openconnect", name: out.Tag, host: address.Hostname(), port: toUInt16(address.Port(), 443)}
	if strings.Trim(address.Path, "/") != "" {
		link.path = address.EscapedPath()
	}
	link.setLogin(options.Username, options.Password)
	link.set("flavor", options.Flavor)
	link.set("group", options.AuthGroup)
	link.set("sni", options.TLS.ServerName)
	link.setBool("insecure", options.TLS.Insecure)
	link.setList("pin", options.TLS.PeerFingerprint)
	link.setBool("no_udp", options.NoUDP)
	link.set("secret", options.CamouflageSecret)
	link.setInt("bmtu", int(options.BaseMTU))
	link.setDialer(options.DialerOptions)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
