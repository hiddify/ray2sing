package ray2sing

import "strings"

// fingerprints are the short uTLS names the core knows; it also knows Xray's hello… names.
var fingerprints = map[string]bool{
	"chrome": true, "firefox": true, "edge": true, "safari": true, "360": true, "qq": true, "ios": true,
	"android": true, "random": true, "randomized": true, "unsafe": true,
}

// cleanLinkValues gives the values that the core reads letter by letter the form it knows, in the
// parameters of a link or the fields of a vmess JSON. A value that Xray takes in another form made
// the core refuse the proxy.
func cleanLinkValues(values map[string]string) {
	for _, key := range []string{"type", "net", "security", "tls", "headertype", "fp", "flow", "encryption", "scy"} {
		value, ok := values[key]
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if key != "encryption" { // a key, with its case
			value = strings.ToLower(value)
		} else if strings.EqualFold(value, "none") {
			value = "none"
		}
		values[key] = value
	}
	if security := values["security"]; security == "xtls" { // the name before REALITY; the flow says the rest
		values["security"] = "tls"
	}
	if tls := values["tls"]; tls == "1" || tls == "true" || tls == "xtls" {
		values["tls"] = "tls"
	}
	switch values["flow"] {
	case "none", "null", "-":
		values["flow"] = ""
	case "xtls-rprx-vision-udp443": // Vision, without Xray's block of UDP port 443, which the core does not have
		values["flow"] = "xtls-rprx-vision"
	}
	switch fp := values["fp"]; {
	case fp == "" || fingerprints[fp] || strings.HasPrefix(fp, "hello") || strings.HasPrefix(fp, "chrome_"):
	case fp == "none":
		values["fp"] = ""
	default: // "chrome131", "randomize": a fingerprint is asked for, and the common one stands for it
		values["fp"] = "chrome"
	}
	if sid, ok := values["sid"]; ok {
		sid, _, _ = strings.Cut(sid, ",")
		values["sid"] = strings.TrimSpace(sid)
	}
	for _, name := range []string{"pbk", "pqv"} { // base64 URL without padding
		if key, ok := values[name]; ok {
			values[name] = strings.NewReplacer("+", "-", " ", "-", "/", "_", "=", "").Replace(strings.TrimSpace(key))
		}
	}
}
