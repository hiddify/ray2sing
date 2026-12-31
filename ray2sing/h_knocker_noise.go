package ray2sing

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-wireguard/hiddify"
)

// The noise of GFW-knocker's Xray-core: wnoise, the kind of packets, wnoisecount, wnoisedelay (milliseconds) and
// wpayloadsize, before a WireGuard or MASQUE tunnel opens. It is the noise mask of finalmask here, whose "gen" has the
// same names. The mask sends it once at the start of the flow, not before each handshake.

const (
	maxKnockerCount   = 50
	maxKnockerDelay   = 100
	maxKnockerPayload = 100
	maxKnockerHeader  = 50
)

// knockerNoiseMask is the mask of any wnoise, or nil without one.
func knockerNoiseMask(d map[string]string) *T.FinalMaskOptions {
	kind := strings.ToLower(strings.TrimSpace(d["wnoise"]))
	limited := func(name string, usual hiddify.Range, most int32) string {
		r := convertRange(d[name])
		if r.To <= 0 || r.From < 0 {
			r = usual
		}
		return fmt.Sprintf("%d-%d", min(r.From, most), min(r.To, most))
	}
	payload := limited("wpayloadsize", hiddify.Range{From: 5, To: 10}, maxKnockerPayload)
	item := map[string]any{
		"count": limited("wnoisecount", hiddify.Range{From: 1, To: 2}, maxKnockerCount),
		"delay": limited("wnoisedelay", hiddify.Range{From: 5, To: 10}, maxKnockerDelay),
	}
	switch kind {
	case "", "none":
		return nil
	case "stun", "sip", "rtp", "srtp", "quicinit":
		item["gen"] = kind
	case "quic", "quicv1":
		item["gen"], item["rand"] = kind, payload
	case "random":
		item["rand"] = payload
	default: // the start of each packet in hex
		if len(kind)%2 != 0 {
			kind += "0"
		}
		header, err := hex.DecodeString(kind)
		if err != nil {
			return nil
		}
		item["type"] = "exp"
		item["packet"] = fmt.Sprintf("<b 0x%x><r %s>", header[:min(len(header), maxKnockerHeader)], payload)
	}
	settings, _ := json.Marshal(map[string]any{"noise": []any{item}})
	return &T.FinalMaskOptions{UDP: []T.FinalMaskItem{{Type: "noise", Settings: settings}}}
}

// wireGuardNoiseMask is that of a wnoise which the noise of the WireGuard device does not have, or nil: quic, random,
// stun, sip and its other presets go out before each handshake.
func wireGuardNoiseMask(d map[string]string) *T.FinalMaskOptions {
	switch kind := strings.ToLower(strings.TrimSpace(d["wnoise"])); kind {
	case "quic", "random":
		return nil
	default:
		if _, isPreset := hiddify.NoisePresetByName(kind); isPreset {
			return nil
		}
	}
	return knockerNoiseMask(d)
}
