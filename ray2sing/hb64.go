package ray2sing

import (
	"encoding/base64"
	"errors"
	"strings"
)

func looksLikeBase64(s string) bool {
	if len(s) < 4 {
		return false
	}
	valid := 0
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z',
			r >= 'a' && r <= 'z',
			r >= '0' && r <= '9',
			r == '+', r == '/', r == '-', r == '_', r == '=':
			valid++
		default:
			return false
		}
	}
	return valid >= len(s)-1 // tolerate 1–2 bad chars
}

// decodeBase64FaultTolerant tries many variants and returns the first successful decode.
// If none succeed it returns an error containing the debug attempts.
func decodeBase64FaultTolerant(raw string) (string, error) {

	raw, ok := unwrapBase64(strings.TrimSpace(raw))
	if !ok {
		return raw, errors.New("several texts, one a line")
	}
	if m := len(raw) % 4; m != 0 {
		raw += strings.Repeat("=", 4-m)
	}

	// Try URL-safe decoding
	data, err := base64.StdEncoding.DecodeString(raw)
	if err == nil {
		return string(data), nil
	}

	// Fallback to standard
	data, err = base64.URLEncoding.DecodeString(raw)
	if err != nil {
		return raw, err
	}
	return string(data), nil
}

// unwrapBase64 joins the lines of a base64 text written in several, as base64 and PHP's chunk_split write a
// long one: its padding is counted without them. ok is false for lines that are texts of their own, such as a
// link each, which joined would run into each other.
func unwrapBase64(raw string) (text string, ok bool) {
	if !strings.Contains(raw, "\n") {
		return raw, true
	}
	var lines []string
	for _, line := range strings.Split(raw, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	// wrapped lines are as long as the first, but for the last
	width, last := len(lines[0]), len(lines)-1
	wrapped, links := len(lines[last]) <= width, 0
	for i, line := range lines {
		wrapped = wrapped && (i == last || len(line) == width)
		if startsLink(line) {
			links++
		}
	}
	// a line of a wrapped text starts with a link too, by chance, but not every one
	if wrapped && links == len(lines) || !wrapped && (links > 1 || links == 1 && !startsLink(lines[0])) {
		return raw, false
	}
	return strings.Join(lines, ""), true
}

// startsLink reports a line that is a base64 text by itself, of a link.
func startsLink(line string) bool {
	decoded, err := base64.RawStdEncoding.DecodeString(strings.NewReplacer("-", "+", "_", "/", "=", "").Replace(line))
	return err == nil && upperScheme.Match(decoded)
}
