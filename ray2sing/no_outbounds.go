package ray2sing

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// NoOutboundsError tells why share links gave no outbound: how many lines there were, which
// kinds of link are not supported, and the first error of a supported one. It keeps no part of a
// link, which carries passwords and addresses: only its scheme, and the error with the link cut out.
type NoOutboundsError struct {
	// Lines is the number of lines read, comments and blank lines left out.
	Lines int
	// Unsupported counts the lines that are not a supported link, by scheme ("happ://"); a line
	// that is no link at all is counted as "text".
	Unsupported map[string]int
	// Failed is the number of supported links that could not be read.
	Failed int
	// FirstScheme and FirstError are the scheme and the error of the first of them.
	FirstScheme string
	FirstError  string
}

// TextLine is the scheme of a line that is no link.
const TextLine = "text"

var schemePattern = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.-]{0,31})://`)

// linkScheme is the scheme of a link with its "://", or TextLine for a line that is no link.
func linkScheme(line string) string {
	if strings.HasPrefix(line, "[Interface]") {
		return "[Interface]"
	}
	if m := schemePattern.FindStringSubmatch(line); m != nil {
		return strings.ToLower(m[1]) + "://"
	}
	return TextLine
}

// isSupportedLink reports a line that one of the parsers reads.
func isSupportedLink(line string) bool {
	for prefix := range configTypes {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	for prefix := range endpointParsers {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

// add counts a line that gave no outbound, with its parser's error; secrets are other forms of the
// line (before base64 decoding) to cut out of the error too.
func (e *NoOutboundsError) add(line string, err error, secrets ...string) {
	scheme := linkScheme(line)
	if !isSupportedLink(line) {
		if e.Unsupported == nil {
			e.Unsupported = map[string]int{}
		}
		e.Unsupported[scheme]++
		return
	}
	e.Failed++
	if e.FirstError == "" {
		e.FirstScheme = scheme
		e.FirstError = redact(err.Error(), append(secrets, line)...)
	}
}

// linkInText is a link quoted in an error: url errors quote the whole link, often without its
// fragment, so the link as given is not enough to find it.
var linkInText = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]*`)

// parsedInText is what a url error could not parse, a part of the link with or without its scheme.
var parsedInText = regexp.MustCompile(`parse "(?:[^"\\]|\\.)*"`)

// redact cuts the link and its values out of a parser's error.
func redact(message string, secrets ...string) string {
	for _, s := range secrets {
		if len(s) >= 4 {
			message = strings.ReplaceAll(message, s, "<link>")
		}
	}
	message = parsedInText.ReplaceAllString(message, `parse "<link>"`)
	message = linkInText.ReplaceAllString(message, "<link>")
	// far more than is told of it below, and little enough to look for each value of a long link in
	const longest = 4096
	done := map[string]bool{}
	var values []string
	for _, s := range secrets {
		for _, link := range strings.Split(s, " -> ") {
			if done[link] {
				continue
			}
			done[link] = true
			values = append(values, linkValues(link)...)
		}
	}
	message = cutBetween(message, longest, values)
	for _, value := range values {
		message = strings.ReplaceAll(message, value, "<value>")
	}
	const shown = 200
	if runes := []rune(message); len(runes) > shown {
		message = string(runes[:shown]) + "…"
	}
	return message
}

// cutBetween cuts message to length at most, before any of values that would be cut in two: what is left
// of one would not be found, and shown.
func cutBetween(message string, length int, values []string) string {
	if len(message) <= length {
		return message
	}
	for passes, moved := 0, true; moved; passes++ {
		moved = false
		for _, value := range values {
			from, to := max(0, length-len(value)+1), min(len(message), length+len(value)-1)
			if at := strings.Index(message[from:to], value); at >= 0 {
				length, moved = from+at, true
			}
		}
		if length < 1024 || passes > 50 {
			return "" // values from end to end
		}
	}
	return message[:length]
}

func (e *NoOutboundsError) Error() string {
	if e.Lines == 0 {
		return "no links found"
	}
	var parts []string
	if len(e.Unsupported) > 0 {
		schemes := make([]string, 0, len(e.Unsupported))
		for scheme := range e.Unsupported {
			schemes = append(schemes, scheme)
		}
		sort.Strings(schemes)
		var kinds []string
		for _, scheme := range schemes {
			if scheme == TextLine {
				kinds = append(kinds, fmt.Sprintf("%d not a link", e.Unsupported[scheme]))
			} else {
				kinds = append(kinds, fmt.Sprintf("%d %s", e.Unsupported[scheme], scheme))
			}
		}
		parts = append(parts, "not supported: "+strings.Join(kinds, ", "))
	}
	if e.Failed > 0 {
		parts = append(parts, fmt.Sprintf("%d could not be read, the first %s: %s", e.Failed, e.FirstScheme, e.FirstError))
	}
	return fmt.Sprintf("none of the %d lines is a config (%s)", e.Lines, strings.Join(parts, "; "))
}
