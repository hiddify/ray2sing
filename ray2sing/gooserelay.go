package ray2sing

import (
	"net"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
)

// GooseRelaySingbox reads a gooserelay:// link. GooseRelayVPN has no link format of its own; this
// one is Hiddify's:
//
//	gooserelay://<tunnel_key>@<google_ip>:<port>?script=<id1>,<id2>&sni=<name1>,<name2>#<name>
//
// The tunnel key (64 hex characters) is the user part. The host is the Google front address
// (google_host); without it the outbound uses its default address, as in
// gooserelay://<tunnel_key>@?script=<id>. script takes deployment IDs, or the deployment URLs the
// Apps Script editor shows (https://script.google.com/macros/s/<id>/exec), separated by commas.
// key=, tunnel_key=, script_keys= and google_host= are read too. The outbound checks the values.
func GooseRelaySingbox(link string) (*T.Outbound, error) {
	u, err := ParseUrl(link, 443)
	if err != nil {
		return nil, err
	}
	// The key is read from the raw URL, not u.Username: ParseUrl tries the user part as base64, and
	// 64 hex characters are valid base64.
	parsed, err := parseLinkURL(link)
	if err != nil {
		return nil, err
	}
	tunnelKey := getOneOfN(u.Params, "", "key", "tunnel_key")
	if tunnelKey == "" && parsed.User != nil {
		tunnelKey = parsed.User.Username()
	}
	googleHost := getOneOfN(u.Params, "", "google_host")
	if googleHost == "" && u.Hostname != "" {
		googleHost = net.JoinHostPort(u.Hostname, strconv.Itoa(int(u.Port)))
	}
	return &T.Outbound{
		Type: C.TypeGooseRelay,
		Tag:  u.Name,
		Options: &T.GooseRelayOptions{
			ScriptKeys: gooseRelayScriptIDs(getOneOfN(u.Params, "", "script", "scripts", "script_keys", "script_key")),
			TunnelKey:  strings.TrimSpace(tunnelKey),
			GoogleHost: googleHost,
			SNI:        splitList(getOneOfN(u.Params, "", "sni")),
		},
	}, nil
}

// gooseRelayScriptIDs splits a comma list of deployment IDs, taking the ID out of a full
// https://script.google.com/macros/s/<id>/exec URL.
func gooseRelayScriptIDs(value string) []string {
	ids := splitList(value)
	for i, id := range ids {
		if _, after, found := strings.Cut(id, "/macros/s/"); found {
			id, _, _ = strings.Cut(after, "/")
			ids[i] = id
		}
	}
	return ids
}

// writeGooseRelayLink is the other half of GooseRelaySingbox.
func writeGooseRelayLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.GooseRelayOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := &shareLink{scheme: "gooserelay", name: out.Tag, user: options.TunnelKey}
	if options.GoogleHost != "" {
		host, port, err := net.SplitHostPort(options.GoogleHost)
		if value, portErr := strconv.ParseUint(port, 10, 16); err == nil && portErr == nil {
			link.host, link.port = host, uint16(value)
		} else {
			link.set("google_host", options.GoogleHost)
		}
	}
	link.setList("script", options.ScriptKeys)
	link.setList("sni", options.SNI)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
