package ray2sing

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// Subscriptions are written by hand, by bots and by many panels, and other apps read links that are
// not quite URLs. What is repaired here is only how a link is written: what it means stays, and a
// link whose meaning is not clear is left as it is, for its parser to say why it can not be read.

// linkStart finds a proxy link in a line of text: at its start, or after a space, a quote, a bracket,
// a bullet or the ":" of a label. http and https are not among them: in a text those are web pages.
var linkStart = regexp.MustCompile("(?i)(?:^|[\\s\"'`“”«‘(\\[<>:•*\\-–|])(" + strings.Join([]string{
	"vless", "vmess", "trojan", "svless", "svmess", "strojan", "ss", "tuic", "juicity", "hysteria2", "hysteria", "hy2",
	"anytls", "snell", "naive\\+https", "naive\\+quic", "naive", "wireguard", "wg", "awg", "warp", "masque", "socks5",
	"socks4", "socks", "mieru", "mierus", "ssh",
}, "|") + ")://")

// upperScheme is a scheme written with capitals.
var upperScheme = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)

// invisible reports the marks that text copied from chats carries: direction marks, a byte order mark.
func invisible(r rune) bool {
	return unicode.Is(unicode.Cf, r) || r == '\u00a0'
}

// linksOfLine gives the links of one line of a subscription, each on a line of its own: a line may
// have a bullet, a number, a label or quotes around the link, and several links with spaces between.
// A line without a link is given back as it is.
func linksOfLine(line string) []string {
	text := strings.TrimLeftFunc(line, func(r rune) bool { return unicode.IsSpace(r) || invisible(r) })
	if strings.HasPrefix(text, "#") || strings.HasPrefix(text, "//") {
		return []string{line}
	}
	start := linkStart.FindStringSubmatchIndex(text)
	if start == nil {
		if scheme := upperScheme.FindString(text); scheme != "" {
			return []string{strings.ToLower(scheme) + text[len(scheme):]}
		}
		return []string{line}
	}
	// a link inside another one, a name or a setting ("inner=vless://…") is not one of the line
	if before := text[:start[2]]; strings.Contains(before, "://") || strings.ContainsAny(before, "#=") {
		return []string{line}
	}
	quote := strings.TrimSpace(text[:start[2]])
	text = text[start[2]:]
	for open, closing := range map[string]string{"`": "`", `"`: `"`, "'": "'", "“": "”", "«": "»", "(": ")", "[": "]", "<": ">", "‘": "’"} {
		if strings.HasSuffix(quote, open) {
			text = strings.TrimSuffix(strings.TrimRight(text, " \t,;"), closing)
			break
		}
	}

	var links []string
	from := 0
	for _, next := range linkStart.FindAllStringSubmatchIndex(text, -1) {
		if next[2] == 0 || !unicode.IsSpace(rune(text[next[2]-1])) {
			continue
		}
		link := strings.TrimSpace(text[from:next[2]])
		if strings.HasSuffix(link, "->") { // a chain
			continue
		}
		links = append(links, link)
		from = next[2]
	}
	links = append(links, text[from:])
	for i, link := range links {
		scheme, rest, _ := strings.Cut(link, "://")
		links[i] = strings.ToLower(scheme) + "://" + rest
	}
	return links
}

var (
	hostPort       = regexp.MustCompile(`@\s*(\[[0-9a-fA-F:.%]+\]|[^\s@/?#\[\]]+)\s*:\s*([0-9]+(?:[-,][0-9]+)*)\s*(?:[/?&]|$)`)
	namedHostPort  = regexp.MustCompile(`@\s*(\[[0-9a-fA-F:.%]+\]|[^\s@/?#\[\]]+)\s*:\s*([0-9]+(?:[-,][0-9]+)*)\s*(?:[/?&#]|$)`) // the same, before a name too
	portAtEnd      = regexp.MustCompile(`:[0-9]+$`)
	authorityBreak = regexp.MustCompile(`[/?&]`)
)

// escapeBadPercent writes a "%" that starts no escape as "%25". It goes over the text once: rebuilt for
// each "%", a link of a few hundred KB of them took minutes.
func escapeBadPercent(text string) string {
	if !strings.Contains(text, "%") {
		return text
	}
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		out.WriteByte(text[i])
		if text[i] == '%' && !(i+2 < len(text) && isHexDigit(text[i+1]) && isHexDigit(text[i+2])) {
			out.WriteString("25")
		}
	}
	return out.String()
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// escapeUserInfo escapes what may not be in the user part of a URL, and keeps the escapes it has.
func escapeUserInfo(user string) string {
	user = escapeBadPercent(user)
	var out strings.Builder
	for i := 0; i < len(user); i++ {
		c := user[i]
		if c == '%' || c == ':' || strings.IndexByte("-._~!$&'()*+,;=", c) >= 0 ||
			c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			out.WriteByte(c)
			continue
		}
		const hex = "0123456789ABCDEF"
		out.WriteString("%" + string(hex[c>>4]) + string(hex[c&15]))
	}
	return out.String()
}

// passwordSchemes are the links that are of no use without a password.
var passwordSchemes = map[string]bool{
	"trojan": true, "strojan": true, "ss": true, "hysteria2": true, "hy2": true, "tuic": true, "juicity": true,
	"anytls": true, "snell": true, "naive": true, "naive+https": true, "naive+quic": true, "ssh": true, "mieru": true,
}

// isPasswordStart reports whether text, what a link has before its first "#", can only be the start of
// a password with a "#" in it. When it may be a server (example.com, pw@example.com, [::1], host:443, or
// base64 of all of it) it is taken as one: else the name of the link would become its server, and the
// password would be sent there.
func isPasswordStart(scheme, text string) bool {
	if text == "" || !passwordSchemes[scheme] {
		return false
	}
	if scheme == "ss" {
		if decoded, err := decodeBase64FaultTolerant(text); err == nil && strings.Contains(decoded, "@") {
			return false
		}
	}
	last := text[strings.LastIndex(text, "@")+1:]
	return !strings.ContainsAny(last, ".[") && !portAtEnd.MatchString(last)
}

// repairAuthority writes the user, host and port of a link as a URL has them: a password with "#",
// "/", "?", "@" or a raw "%", spaces around the host or the port, and "&" where "?" has to be.
func repairAuthority(link string) string {
	scheme, rest, ok := strings.Cut(link, "://")
	if !ok || strings.HasPrefix(scheme, "http") {
		return link
	}
	before, name, named := strings.Cut(rest, "#")
	end := len(before)
	if i := strings.IndexAny(before, "/?"); i >= 0 {
		end = i
	}
	at := hostPort.FindStringSubmatchIndex(before)
	switch {
	case at == nil && named && strings.IndexAny(before, "?") < 0:
		// the "#" is one of the password when no server comes before it and one comes after it; else it
		// starts the name, which may have an "@" too ("join @channel:2")
		if at = namedHostPort.FindStringSubmatchIndex(rest); at == nil || at[0] <= len(before) ||
			!isPasswordStart(scheme, before) || strings.ContainsAny(rest[len(before):at[0]], " \t") {
			return link
		}
		after := rest[at[5]:]
		before, name, named = strings.Cut(after, "#")
		before = rest[:at[5]] + before
	case at == nil:
		return link
	case at[0] >= end && strings.Contains(before[:end], "@"):
		return link // the match is in the path or the query of a link that has its server
	case at[0] >= end && portAtEnd.MatchString(before[:end]):
		return link
	}
	// the last "@" before the server: a password may have one, and the match is of the first
	for {
		stop := len(before)
		if i := authorityBreak.FindStringIndex(before[at[5]:]); i != nil {
			stop = at[5] + i[0]
		}
		next := hostPort.FindStringSubmatchIndex(before[at[0]+1 : stop])
		if next == nil {
			break
		}
		for i := range next {
			next[i] += at[0] + 1
		}
		at = next
	}
	query := strings.TrimSpace(before[at[5]:])
	if strings.HasPrefix(query, "&") {
		query = "?" + query[1:]
	}
	link = scheme + "://" + escapeUserInfo(strings.TrimSpace(before[:at[0]])) + "@" + before[at[2]:at[3]] + ":" + before[at[4]:at[5]] + query
	if named {
		link += "#" + name
	}
	return link
}

// linkQuery reads a link's parameters. url.Query drops a parameter with a raw "%" or ";", so the
// path or the plugin of the link was lost; here the first is kept as written.
func linkQuery(query string) url.Values {
	values := url.Values{}
	for _, pair := range strings.Split(strings.TrimLeft(query, "?& "), "&") {
		if pair == "" {
			continue
		}
		key, value, _ := strings.Cut(pair, "=")
		key, _ = url.QueryUnescape(escapeBadPercent(key))
		value, _ = url.QueryUnescape(escapeBadPercent(value))
		values.Add(key, value)
	}
	return values
}

// decodeLinkBody rewrites a link that has its server in base64 as the plain link:
// vless://BASE64(uuid@host:port?type=ws), and the Shadowrocket form
// vless://BASE64(auto:uuid@host:port)?remarks=name&obfs=websocket&tls=1.
func decodeLinkBody(link string) string {
	scheme, rest, _ := strings.Cut(link, "://")
	switch scheme {
	case "vless", "vmess", "trojan":
	default:
		return link
	}
	end := len(rest)
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		end = i
	}
	encoded := strings.TrimSuffix(rest[:end], "/")
	if strings.ContainsAny(encoded, "@{") {
		return link
	}
	body, err := decodeBase64FaultTolerant(encoded)
	body = strings.TrimSpace(body)
	if err != nil || !hostPort.MatchString(body) || strings.HasPrefix(body, "{") {
		return link
	}
	for _, r := range body {
		if r == unicode.ReplacementChar || unicode.IsControl(r) {
			return link
		}
	}
	tail := rest[end:]
	if strings.ContainsAny(body, "?#") {
		if strings.Contains(body, "?") && strings.HasPrefix(tail, "?") {
			tail = "&" + tail[1:]
		}
		return scheme + "://" + body + tail
	}
	user, server, _ := strings.Cut(body, "@")
	method, id, hasMethod := strings.Cut(user, ":")
	if !hasMethod || scheme == "trojan" {
		return scheme + "://" + body + tail
	}

	query, name, _ := strings.Cut(strings.TrimPrefix(tail, "?"), "#")
	params := linkQuery(query)
	take := func(key string) string {
		value := params.Get(key)
		params.Del(key)
		return value
	}
	set := func(key, value string) {
		if value != "" && params.Get(key) == "" {
			params.Set(key, value)
		}
	}
	if scheme == "vmess" {
		set("encryption", method)
	}
	if remarks := take("remarks"); remarks != "" {
		name = url.PathEscape(remarks)
	}
	tls := take("tls")
	switch {
	case params.Get("pbk") != "":
		set("security", "reality")
	case toBool(tls, false) || tls == "tls":
		set("security", "tls")
	}
	set("sni", take("peer"))
	host := take("obfsParam")
	var headers map[string]string
	if json.Unmarshal([]byte(host), &headers) == nil {
		host = headers["Host"]
	}
	set("host", host)
	switch obfs := take("obfs"); obfs {
	case "websocket":
		set("type", "ws")
	case "none", "":
	case "http": // HTTP obfuscation over raw TCP
		set("headerType", "http")
	default:
		set("type", obfs)
	}
	if take("xtls") == "2" {
		set("flow", "xtls-rprx-vision")
	}
	return scheme + "://" + id + "@" + server + "?" + params.Encode() + "#" + name
}
