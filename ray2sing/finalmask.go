package ray2sing

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/hiddify/finalmask"
	T "github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	sjson "github.com/sagernet/sing/common/json"
)

var finalMaskQueryPattern = regexp.MustCompile(`[?&]fm=([^&#]*)`)

// finalMaskParam returns the Xray finalmask JSON of a link: the fm= query parameter
// (URL-encoded) or, for base64 vmess links, the "fm" key (a JSON string or object).
func finalMaskParam(config string) (string, error) {
	if match := finalMaskQueryPattern.FindStringSubmatch(config); match != nil {
		return url.QueryUnescape(escapeBadPercent(match[1]))
	}
	scheme, _, ok := strings.Cut(config, "://")
	if !ok || scheme != "vmess" && scheme != "svmess" {
		return "", nil
	}
	decoded, _, err := vmessJSON(config)
	if err != nil {
		return "", nil
	}
	var data map[string]json.RawMessage
	if json.Unmarshal([]byte(decoded), &data) != nil {
		return "", nil
	}
	raw := data["fm"]
	var str string
	if json.Unmarshal(raw, &str) == nil {
		return str, nil
	}
	if len(raw) > 0 && raw[0] == '{' {
		return string(raw), nil
	}
	return "", nil
}

// clientMasks are the tcp masks the server does not know of: without one of them the others still work.
var clientMasks = []string{"decoy222", "fakehost2", "ghost", "tcp-reset"}

// parseFinalMask reads the fm= of a link. A mask of clientMasks that can not be used, such as a strict
// tcp-reset outside Linux and Android, is left out alone: the result is then the other masks and the error.
// Without the others the proxy would connect with the server name that a ghost next to it hides.
func parseFinalMask(config string) (*T.FinalMaskOptions, error) {
	content, err := finalMaskParam(config)
	if err != nil {
		return nil, E.Cause(err, "decode")
	}
	if strings.TrimSpace(content) == "" {
		return nil, nil
	}
	var options T.FinalMaskOptions
	if err := sjson.Unmarshal([]byte(content), &options); err != nil {
		return nil, err
	}
	renameMkcpMasks(options.UDP)
	_, maskErr := finalmask.Build(&options)
	if maskErr != nil {
		options.TCP = slices.DeleteFunc(options.TCP, func(mask T.FinalMaskItem) bool {
			if !slices.Contains(clientMasks, strings.ToLower(mask.Type)) {
				return false
			}
			_, err := finalmask.Build(&T.FinalMaskOptions{TCP: []T.FinalMaskItem{mask}})
			return err != nil
		})
		if _, err := finalmask.Build(&options); err != nil {
			return nil, maskErr
		}
	}
	if options.IsEmpty() {
		return nil, maskErr
	}
	return &options, maskErr
}

var dialModeQueryPattern = regexp.MustCompile(`[?&]dialMode=([^&#]*)`)

// dialModeMask is the tcp mask of a link's dialMode= (Xray's sockopt.dialMode), or nil without
// one: "oob.<b>,<b>,..." sends the first writes with those bytes as TCP urgent data, the oob mask, and
// "Decoy222.auto.<name>" and the like send a decoy ClientHello first, the decoy222 mask.
func dialModeMask(config string) (*T.FinalMaskItem, error) {
	match := dialModeQueryPattern.FindStringSubmatch(config)
	if match == nil {
		return nil, nil
	}
	mode, err := url.QueryUnescape(match[1])
	if err != nil {
		return nil, err
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		return nil, nil
	}
	if decoy, isDecoy := strings.CutPrefix(mode, "decoy222."); isDecoy {
		settings, _ := json.Marshal(map[string]string{"mode": decoy})
		mask := T.FinalMaskItem{Type: "decoy222", Settings: settings}
		if _, err := finalmask.Build(&T.FinalMaskOptions{TCP: []T.FinalMaskItem{mask}}); err != nil {
			return nil, err
		}
		return &mask, nil
	}
	list, isOOB := strings.CutPrefix(mode, "oob.")
	if !isOOB {
		return nil, E.New("unsupported mode ", mode)
	}
	var oobBytes []int
	for _, part := range strings.Split(list, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 0 || n > 255 {
			return nil, E.New("invalid byte ", part, " in ", mode)
		}
		oobBytes = append(oobBytes, n)
	}
	settings, _ := json.Marshal(map[string][]int{"bytes": oobBytes})
	return &T.FinalMaskItem{Type: "oob", Settings: settings}, nil
}

// applyFinalMask sets the link's fm= finalmask on the outbound/endpoint dialer, with its dialMode=
// as the last tcp mask: in Xray the dial mode works on the socket, under every finalmask mask.
//
// One of them that can not be read (cut short, a text in its place, a mask that is not known) does not take
// the server with it: it is left out, as v2rayNG does with an fm that is no JSON, and told in FieldErrors. Of an
// fm with a mask that only the client needs, only that mask is left out (parseFinalMask).
func applyFinalMask(config string, outend *OutEnd) error {
	var fieldErrors []T.FieldError
	linkMask, err := parseFinalMask(config)
	if err != nil {
		fieldErrors = append(fieldErrors, fieldError("fm", err, config))
	}
	dialMode, err := dialModeMask(config)
	if err != nil {
		dialMode = nil
		fieldErrors = append(fieldErrors, fieldError("dialMode", err, config))
	}
	fieldErrors = append(fieldErrors, xhttpExtraErrors(config, outend)...)
	finalMask := linkMask
	if dialMode != nil {
		if finalMask == nil {
			finalMask = &T.FinalMaskOptions{}
		}
		finalMask.TCP = append(finalMask.TCP, *dialMode)
	}
	if finalMask == nil && len(fieldErrors) == 0 {
		return nil
	}
	var options any
	if outend.outbound != nil {
		options = outend.outbound.Options
	} else if outend.endpoint != nil {
		options = outend.endpoint.Options
	}
	wrapper, ok := options.(T.DialerOptionsWrapper)
	if !ok {
		if finalMask == nil {
			return nil // only errors, and nowhere to keep them
		}
		return E.New("fm: this config type has no dialer")
	}
	dialer := wrapper.TakeDialerOptions()
	dialer.FieldErrors = append(dialer.FieldErrors, fieldErrors...)
	if finalMask == nil {
		wrapper.ReplaceDialerOptions(dialer)
		return nil
	}
	if linkMask == nil && dialer.FinalMask != nil { // dialMode= next to the masks of an mKCP link
		finalMask.UDP = dialer.FinalMask.UDP
	}
	dialer.FinalMask = finalMask
	if finalmask.RefusesFastOpen(finalMask) != "" {
		// such a mask needs a connection before the first write, so it wins over tfo=1: with both the
		// link never connected
		dialer.TCPFastOpen = false
	}
	wrapper.ReplaceDialerOptions(dialer)
	return nil
}

// renameMkcpMasks gives the mKCP masks the name they have in newer Xray: in 26.3 each had its own
// (mkcp-original, mkcp-aes128gcm, header-dns, …). They are the same on the wire.
func renameMkcpMasks(masks []T.FinalMaskItem) {
	for i, mask := range masks {
		var old struct {
			Password string `json:"password"`
			Domain   string `json:"domain"`
		}
		_ = json.Unmarshal(mask.Settings, &old)
		settings := map[string]string{}
		name := strings.ToLower(mask.Type)
		switch header, isHeader := strings.CutPrefix(name, "header-"); {
		case name == "mkcp-original":
		case name == "mkcp-aes128gcm":
			settings["value"] = old.Password
		case isHeader && kcpHeaders[header] != "":
			settings["header"] = kcpHeaders[header]
			if old.Domain != "" {
				settings["value"] = old.Domain
			}
		default:
			continue
		}
		masks[i].Type = "mkcp-legacy"
		masks[i].Settings, _ = json.Marshal(settings)
	}
}
