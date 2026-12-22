package ray2sing

// SkippedLinks tells which lines of a subscription gave no outbound while others did. Like
// NoOutboundsError, it keeps no part of a link.
type SkippedLinks struct {
	// Count is the number of lines left out.
	Count int
	// FirstReason is why the first of them was left out.
	FirstReason string
}

// add counts a line by why its links could not be read; a line with nothing to tell (an entry that
// only shows the subscription's usage) is not one left out.
func (s *SkippedLinks) add(line *NoOutboundsError) {
	if line.Failed == 0 && len(line.Unsupported) == 0 {
		return
	}
	s.Count++
	if s.FirstReason != "" {
		return
	}
	if line.Failed > 0 {
		s.FirstReason = line.FirstScheme + " " + line.FirstError
		return
	}
	for scheme := range line.Unsupported {
		s.FirstReason = "not supported: " + scheme
	}
}
