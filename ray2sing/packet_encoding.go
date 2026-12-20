package ray2sing

import "strings"

// normalizePacketEncoding maps the packetEncoding value of an Xray share link
// to what sing-box accepts: "" (plain), "packetaddr" or "xudp".
// Xray names: "none" (no encoding), "packet" (= packetaddr), "xudp".
// A missing or unknown value keeps the default xudp.
func normalizePacketEncoding(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "none":
		return ""
	case "packet", "packetaddr":
		return "packetaddr"
	default:
		return "xudp"
	}
}
