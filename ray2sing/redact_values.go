package ray2sing

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// kindKeys are the fields of links that choose one of a few known words. Their value is what a user has
// to know of a link that is not supported ("unknown obfs type: xplus"), and it is no secret.
var kindKeys = map[string]bool{
	"type": true, "net": true, "network": true, "obfs": true, "security": true, "tls": true, "encryption": true, "scy": true,
	"headertype": true, "mode": true, "flow": true, "fp": true, "alpn": true, "protocol": true, "method": true, "cipher": true,
	"flavor": true, "congestion_control": true, "congestion": true, "plugin": true, "version": true, "v": true,
}

// linkValues are the values in a link that an error must not show, the longest first: the user info, the
// server, the path, the name, and each parameter that chooses no kind; decoded and as they are written.
func linkValues(link string) []string {
	var values []string
	known := map[string]bool{}
	addForm := func(form string) {
		if len(form) >= 4 && !known[form] {
			known[form] = true
			values = append(values, form)
		}
	}
	add := func(value string) {
		addForm(value)
		addForm(strings.Trim(strconv.Quote(value), `"`))
		// a list, whose items are read one by one
		for _, item := range strings.Split(value, ",") {
			item = strings.TrimSpace(item)
			addForm(item)
			address, _, _ := strings.Cut(item, "/") // of an address with its prefix
			addForm(address)
		}
	}
	var addJSON func(key string, value any)
	addJSON = func(key string, value any) {
		switch value := value.(type) {
		case string:
			if !kindKeys[strings.ToLower(key)] {
				add(value)
			}
		case json.Number:
			add(value.String())
		case map[string]any:
			for key, value := range value {
				addJSON(key, value)
			}
		case []any:
			for _, item := range value {
				addJSON(key, item)
			}
		}
	}
	addText := func(key, text string) {
		decoder := json.NewDecoder(strings.NewReader(text))
		decoder.UseNumber()
		var tree any
		if strings.HasPrefix(strings.TrimSpace(text), "{") && decoder.Decode(&tree) == nil {
			addJSON("", tree)
		}
		addJSON(key, text)
	}
	unescape := func(text string) string {
		if decoded, err := url.PathUnescape(escapeBadPercent(text)); err == nil {
			return decoded
		}
		return text
	}

	_, rest, isLink := strings.Cut(link, "://")
	if !isLink { // a WireGuard .conf, an .ovpn file: a value a line
		for _, line := range strings.Split(link, "\n") {
			if _, value, found := strings.Cut(line, "="); found {
				add(strings.TrimSpace(value))
			}
		}
		return sortedValues(values)
	}
	rest, name, _ := strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	add(name)
	add(unescape(name))
	for _, pair := range strings.Split(query, "&") {
		key, value, _ := strings.Cut(pair, "=")
		if !kindKeys[strings.ToLower(key)] {
			add(value)
		}
		addText(key, unescape(value))
		addText(key, strings.ReplaceAll(unescape(value), "+", " "))
	}
	for _, body := range []string{rest, unescape(rest)} {
		add(body)
		if decoded, err := decodeBase64IfNeeded(body); err == nil {
			addText("", decoded)
			body = decoded
		}
		user, server := "", body
		if at := strings.LastIndex(body, "@"); at >= 0 {
			user, server = body[:at], body[at+1:]
		}
		add(user)
		if decoded, err := decodeBase64IfNeeded(user); err == nil {
			add(decoded)
			user += ":" + decoded
		}
		for _, part := range strings.Split(user, ":") {
			add(part)
			add(unescape(part))
		}
		server, path, _ := strings.Cut(server, "/")
		add(path)
		add(server)
		if colon := strings.LastIndex(server, ":"); colon >= 0 {
			add(strings.Trim(server[:colon], "[]"))
			add(server[colon+1:])
		}
	}
	return sortedValues(values)
}

func sortedValues(values []string) []string {
	slices.SortStableFunc(values, func(a, b string) int { return len(b) - len(a) })
	return values
}
