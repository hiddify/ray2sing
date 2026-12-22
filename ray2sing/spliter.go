package ray2sing

import (
	"regexp"
	"sort"
	"strings"
)

func buildRegex() *regexp.Regexp {
	prefixSet := map[string]struct{}{}

	for k := range configTypes {
		prefixSet[k] = struct{}{}
	}
	for k := range endpointParsers {
		prefixSet[k] = struct{}{}
	}
	for k := range xrayConfigTypes {
		prefixSet[k] = struct{}{}
	}

	var prefixes []string
	for k := range prefixSet {
		prefixes = append(prefixes, ""+regexp.QuoteMeta(k))
	}

	// IMPORTANT: longest first
	sort.Slice(prefixes, func(i, j int) bool {
		return len(prefixes[i]) > len(prefixes[j])
	})

	// Also split on any URI scheme at line start (e.g. tg://) so unsupported
	// share links are not swallowed into the previous config's fragment/name.
	pattern := `(?m)^(?:` + strings.Join(prefixes, "|") + `|[a-zA-Z][a-zA-Z0-9+.-]*://)`

	return regexp.MustCompile(pattern)
}

var splitPattern = buildRegex()

// separatorPattern matches a "===" or "#===" line that explicitly separates configs,
// e.g. several WireGuard .conf files pasted together.
var separatorPattern = regexp.MustCompile(`(?m)^[ \t]*#?[ \t]*={3,}[ \t]*\r?$`)

// boxSeparatorPattern is a rule of box-drawing characters between configs, which channels
// glue to the end of a config: "PersistentKeepalive = 25─────────".
var boxSeparatorPattern = regexp.MustCompile(`[─━]{3,}`)

// confNamePattern is the "# Name = ..." comment that WGTunnel and AmneziaVPN write before a
// conf's [Interface]: it moves inside, where comments are not dropped and the split keeps it.
var confNamePattern = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*Name[ \t]*=[ \t]*(.*?)[ \t]*\r?\n[ \t]*\[Interface\]`)

func isSeparatorLine(line string) bool {
	return separatorPattern.MatchString(line)
}

// removeCommentLines drops whole-line "#" and "//" comments, so a comment inside a
// multi-line config (e.g. a WireGuard [Interface] block) does not cut it in half.
func removeCommentLines(text string) string {
	lines := strings.Split(text, "\n")
	kept := lines[:0]
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func splitByPrefix(text string) []string {
	var result []string
	// split on separators before dropping comments, since "#===" is also a comment
	for _, segment := range separatorPattern.Split(text, -1) {
		result = append(result, splitSegmentByPrefix(removeCommentLines(segment))...)
	}
	return result
}

func splitSegmentByPrefix(text string) []string {
	indexes := splitPattern.FindAllStringIndex(text, -1)

	if len(indexes) == 0 {
		return []string{text}
	}

	var result []string

	// Preserve header
	// if indexes[0][0] > 0 {
	// 	result = append(result, text[:indexes[0][0]])
	// }

	for i := 0; i < len(indexes); i++ {
		start := indexes[i][0]

		var end int
		if i+1 < len(indexes) {
			end = indexes[i+1][0]
		} else {
			end = len(text)
		}

		result = append(result, text[start:end])
	}

	return result
}
func expandDecodedConfig(configs string) []string {
	configs = boxSeparatorPattern.ReplaceAllString(configs, "\n")
	configs = confNamePattern.ReplaceAllString(configs, "[Interface]\nName = $1")
	res := []string{}
	add := func(config ...string) {
		for _, c := range config {
			tc := strings.TrimSpace(c)
			if tc == "" || tc[0] == '#' || tc[0] == '/' {
				continue
			}
			res = append(res, tc)
		}
	}

	configs2 := []string{}
	for _, config := range strings.Split(configs, "\n") {
		if isSeparatorLine(config) {
			configs2 = append(configs2, config)
			continue
		}
		configDecoded, err := decodeBase64IfNeeded(config)
		if err != nil {
			configDecoded = config
		}
		for _, line := range strings.Split(strings.ReplaceAll(configDecoded, "\r", "\n"), "\n") {
			configs2 = append(configs2, linksOfLine(line)...)
		}
	}

	newConfigs := splitByPrefix(strings.Join(configs2, "\n"))

	add(newConfigs...)

	return res
}
