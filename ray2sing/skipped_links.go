package ray2sing

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// MaxSkippedLinks bounds the links listed by SkippedLinks: a file that is mostly not links would list
// every line of it.
const MaxSkippedLinks = 200

// SkippedLinks tells which lines of a subscription gave no outbound while others did. Like
// NoOutboundsError, it keeps no part of a link, but for the name of each.
type SkippedLinks struct {
	// Count is the number of lines left out.
	Count int
	// FirstReason is why the first of them was left out.
	FirstReason string
	// Links are the lines left out, the first MaxSkippedLinks of them.
	Links []SkippedLink
}

// SkippedLink is a line that gave no outbound.
type SkippedLink struct {
	// Name is the name its link has, empty without one. It is the user's to see and may tell anything: unlike
	// Reason, it does not belong in a log.
	Name string
	// Number is its place among the configs of the subscription, from 1; comments and blank lines are not
	// counted; 0 when it is not known.
	Number int
	// Reason is why it could not be read, with the scheme of its link.
	Reason string
}

// addLine counts the line at number by why its links could not be read; a line with nothing to tell (an entry
// that only shows the subscription's usage) is not one left out.
func (s *SkippedLinks) addLine(number int, link string, line *NoOutboundsError) {
	var reason string
	if line.Failed > 0 {
		reason = line.FirstScheme + " " + line.FirstError
	} else {
		for scheme := range line.Unsupported {
			reason = "not supported: " + scheme
		}
	}
	if reason != "" {
		s.Add(number, linkName(link), reason)
	}
}

// Add counts one more left out, the link at number with this name, for reason.
func (s *SkippedLinks) Add(number int, name string, reason string) {
	s.Count++
	if s.FirstReason == "" {
		s.FirstReason = reason
	}
	if len(s.Links) < MaxSkippedLinks {
		s.Links = append(s.Links, SkippedLink{Number: number, Name: cleanName(name), Reason: reason})
	}
}

// maxLinkName bounds a name in runes: a broken line can be one long name.
const maxLinkName = 100

var nextHopPattern = regexp.MustCompile(` -> [a-zA-Z][a-zA-Z0-9+.-]*://`)

// linkName is the name of a link that may be broken, of its first hop for a chain; empty without one.
func linkName(link string) string {
	scheme := linkScheme(link)
	if scheme == TextLine {
		return ""
	}
	if hop := nextHopPattern.FindStringIndex(link); hop != nil {
		link = link[:hop[0]]
	}
	if scheme == "vmess://" || scheme == "svmess://" {
		var fields struct {
			Name string `json:"ps"`
		}
		if content, _, err := vmessJSON(link); err == nil && json.Unmarshal([]byte(content), &fields) == nil && fields.Name != "" {
			return fields.Name
		}
	}
	_, name, _ := strings.Cut(link, "#")
	if unescaped, err := url.PathUnescape(escapeBadPercent(name)); err == nil {
		name = unescaped
	}
	return name
}

// cleanName is name on one line and not too long.
func cleanName(name string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return ' '
		}
		return r
	}, name))
	if runes := []rune(name); len(runes) > maxLinkName {
		return string(runes[:maxLinkName]) + "…"
	}
	return name
}
