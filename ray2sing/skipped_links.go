package ray2sing

// MaxSkippedLinks bounds the links listed by SkippedLinks: a file that is mostly not links would list
// every line of it.
const MaxSkippedLinks = 200

// SkippedLinks tells which lines of a subscription gave no outbound while others did. Like
// NoOutboundsError, it keeps no part of a link.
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
	// Number is its place among the configs of the subscription, from 1; comments and blank lines are not
	// counted; 0 when it is not known.
	Number int
	// Reason is why it could not be read, with the scheme of its link.
	Reason string
}

// addLine counts the line at number by why its links could not be read; a line with nothing to tell (an entry
// that only shows the subscription's usage) is not one left out.
func (s *SkippedLinks) addLine(number int, line *NoOutboundsError) {
	var reason string
	if line.Failed > 0 {
		reason = line.FirstScheme + " " + line.FirstError
	} else {
		for scheme := range line.Unsupported {
			reason = "not supported: " + scheme
		}
	}
	if reason != "" {
		s.Add(number, reason)
	}
}

// Add counts one more left out, the link at number, for reason.
func (s *SkippedLinks) Add(number int, reason string) {
	s.Count++
	if s.FirstReason == "" {
		s.FirstReason = reason
	}
	if len(s.Links) < MaxSkippedLinks {
		s.Links = append(s.Links, SkippedLink{Number: number, Reason: reason})
	}
}
