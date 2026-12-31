package ray2sing

import (
	"encoding/json"
	"errors"
	"strings"

	T "github.com/sagernet/sing-box/option"
)

// maxFieldReason bounds a reason in runes.
const maxFieldReason = 300

// fieldError tells that field of link could not be read. The user sees it, and reports may have it: like
// SkippedLink.Reason, it has no value of the link.
func fieldError(field string, err error, link string) T.FieldError {
	reason := []rune(redact(err.Error(), link))
	if len(reason) > maxFieldReason {
		reason = append(reason[:maxFieldReason], '…')
	}
	return T.FieldError{Field: field, Reason: string(reason)}
}

// xhttpExtraErrors tells of an extra= of an XHTTP link that parseXHTTPExtra could not read, whole or in part.
func xhttpExtraErrors(link string, outend *OutEnd) []T.FieldError {
	if outend.outbound == nil {
		return nil
	}
	var transport *T.V2RayTransportOptions
	switch options := outend.outbound.Options.(type) {
	case *T.VLESSOutboundOptions:
		transport = options.Transport
	case *T.VMessOutboundOptions:
		transport = options.Transport
	case *T.TrojanOutboundOptions:
		transport = options.Transport
	}
	if transport == nil || transport.Type != "xhttp" {
		return nil
	}
	extra := linkExtra(link)
	if extra == "" {
		return nil
	}
	_, err := readXHTTPExtra(extra)
	if err == nil {
		return nil
	}
	var wrongType *json.UnmarshalTypeError
	if errors.As(err, &wrongType) && wrongType.Field != "" {
		// only that field is left out, the rest of the extra is used
		return []T.FieldError{{Field: "extra." + wrongType.Field, Reason: "not of the right type: " + strings.Fields(wrongType.Value)[0]}}
	}
	return []T.FieldError{fieldError("extra", err, link)}
}

// linkExtra is the extra of a link as getTransportOptions gets it.
func linkExtra(link string) string {
	if strings.HasPrefix(link, "vmess://") || strings.HasPrefix(link, "svmess://") {
		if content, _, err := vmessJSON(link); err == nil {
			var fields map[string]any
			if json.Unmarshal([]byte(content), &fields) == nil {
				extra, _ := fields["extra"].(string)
				return strings.TrimSpace(extra)
			}
		}
	}
	parsed, err := ParseUrl(link, 443)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(parsed.Params["extra"])
}
