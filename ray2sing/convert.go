package ray2sing

import (
	"context"
	"fmt"
	"runtime"

	"strconv"
	"strings"

	_ "github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	T "github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

var configTypes = map[string]ParserFunc{
	"vmess://":       VmessSingbox,
	"vless://":       VlessSingbox,
	"trojan://":      TrojanSingbox,
	"svmess://":      VmessSingbox,
	"svless://":      VlessSingbox,
	"strojan://":     TrojanSingbox,
	"ss://":          ShadowsocksSingbox,
	"tuic://":        TuicSingbox,
	"juicity://":     JuicitySingbox,
	"gooserelay://":  GooseRelaySingbox,
	"hysteria://":    HysteriaSingbox,
	"hysteria2://":   Hysteria2Singbox,
	"hy2://":         Hysteria2Singbox,
	"ssh://":         SSHSingbox,
	"naive://":       NaiveSingbox,
	"naive+https://": NaiveSingbox,
	"naive+quic://":  NaiveSingbox,
	"anytls://":      AnyTLSSingbox,
	"snell://":       SnellSingbox,

	"ssconf://":      BeepassSingbox,
	"direct://":      DirectSingbox,
	"socks://":       SocksSingbox,
	"socks4://":      SocksSingbox,
	"socks4a://":     SocksSingbox,
	"socks5://":      SocksSingbox,
	"socks5h://":     SocksSingbox,
	"phttp://":       HttpSingbox,
	"phttps://":      HttpsSingbox,
	"http://":        HttpSingbox,
	"https://":       HttpsSingbox,
	"xvmess://":      VmessXray,
	"xvless://":      VlessXray,
	"xtrojan://":     TrojanXray,
	"xdirect://":     DirectXray,
	"mieru://":       MieruSingbox,
	"mierus://":      MieruSingbox,
	"psiphon://":     PsiphonSingbox,
	"dnstt://":       DnsttSingbox,
	"masterdns://":   MasterdnsSingbox,
	"soar://":        SoarSingbox,
	"slipnet://":     SlipnetSingbox,
	"slipnet-enc://": SlipnetSingbox,
	"dnst://":        DnstSingbox,
	"masque://":      MasqueSingbox,
	"sq://":          ShadowQUICSingbox,
	"shadowquic://":  ShadowQUICSingbox,
	"aether://":      AetherSingbox,
	"tor://":         TorSingbox,
}
var endpointParsers = map[string]EndpointParserFunc{
	"wg://":          AWGSingbox,
	"wireguard://":   AWGSingbox,
	"warp://":        WarpSingbox,
	"awg://":         AWGSingbox,
	"[Interface]":    AWGSingboxTxt,
	"ovpn://":        OpenVPNSingbox,
	"sstp://":        SSTPSingbox,
	"openconnect://": OpenConnectSingbox,
	"zedsecure://":   ZedSecureSingbox,
	"vpn://":         AmneziaVPNSingbox,
}
var xrayConfigTypes = map[string]ParserFunc{
	"vmess://":  VmessXray,
	"vless://":  VlessXray,
	"trojan://": TrojanXray,
	"direct://": DirectXray,
}

func decodeUrlBase64IfNeeded(config string) string {
	splt := strings.SplitN(config, "://", 2)
	if len(splt) < 2 {
		//return config
	}
	rest, _ := decodeBase64IfNeeded(splt[1])
	// fmt.Println(rest, err)
	return splt[0] + "://" + rest
}

type OutEnd struct {
	outbound *T.Outbound
	endpoint *T.Endpoint
}

func processSingleConfig(config string, useXrayWhenPossible bool) (outend *OutEnd, err error) {
	return processConfig(context.Background(), config, useXrayWhenPossible)
}

// processConfig is processSingleConfig; ctx bounds what the reading of a link fetches.
func processConfig(ctx context.Context, config string, useXrayWhenPossible bool) (outend *OutEnd, err error) {
	defer func() {
		if r := recover(); r != nil {
			outend = nil
			stackTrace := make([]byte, 1024)
			s := runtime.Stack(stackTrace, false)
			stackStr := fmt.Sprint(string(stackTrace[:s]))
			err = E.New("Error in Parsing:", r, "Stack trace:", stackStr)
		}
	}()
	// configDecoded := decodeUrlBase64IfNeeded(config)
	outend = &OutEnd{}
	if false && (useXrayWhenPossible || strings.Contains(config, "&core=xray")) {
		for k, v := range xrayConfigTypes {
			if strings.HasPrefix(config, k) {
				outend.outbound, err = v(config)
				break
			}
		}
	}
	if strings.HasPrefix(config, "masque://") { // a WARP one is a warp endpoint, see MasqueLinkSingbox
		outend.outbound, outend.endpoint, err = MasqueLinkSingbox(config)
	} else if strings.HasPrefix(config, "ssconf://") {
		outend.outbound, err = beepassSingbox(ctx, config)
	} else if outend.outbound == nil {
		for k, v := range configTypes {
			if strings.HasPrefix(config, k) {
				outend.outbound, err = v(config)
				break
			}
		}
		for k, v := range endpointParsers {
			if strings.HasPrefix(config, k) {
				outend.endpoint, err = v(config)
				break
			}
		}
	}

	if err != nil {
		return nil, err
	}
	if outend.endpoint == nil && outend.outbound == nil {
		return nil, E.New("Not supported config type")
	}
	if err := applyFinalMask(config, outend); err != nil {
		return nil, err
	}
	if outend.outbound != nil && outend.outbound.Tag == "" {
		outend.outbound.Tag = outend.outbound.Type
	}
	if outend.endpoint != nil && outend.endpoint.Tag == "" {
		outend.endpoint.Tag = outend.endpoint.Type
	}

	if err := checkStorable(outend); err != nil {
		return nil, err
	}
	return outend, nil
}

func GenerateConfigLite(input string, useXrayWhenPossible bool) (*option.Options, error) {
	options, _, err := generateConfig(context.Background(), input, useXrayWhenPossible)
	return options, err
}

// generateConfig reads the links of input. skipped tells which lines gave no outbound while others did;
// when none did, err tells it.
func generateConfig(ctx context.Context, input string, useXrayWhenPossible bool) (options *option.Options, skipped *SkippedLinks, err error) {
	// a .ovpn file is one profile, its certificates included: not lines to split and decode
	if isOpenVPNProfile(input) {
		endpoint, err := ParseOVPN(input, "", "", "")
		if err != nil {
			return nil, nil, err
		}
		endpoint.Tag += " § 0"
		return &T.Options{Endpoints: []T.Endpoint{*endpoint}}, &SkippedLinks{}, nil
	}

	configArray := expandDecodedConfig(input)
	ctx, cancel := context.WithTimeout(ctx, ssconfTotalTimeout) // only an ssconf link fetches
	defer cancel()

	var outbounds []T.Outbound
	var endpoints []T.Endpoint
	var declaredIPv6 map[string]bool // a link's ipv6=1 or ipv6=0, by the final tag
	counter := 0
	failures := &NoOutboundsError{} // why the lines gave no outbound, when none did
	skipped = &SkippedLinks{}

	for _, config := range configArray {
		if len(config) < 5 || config[0] == '#' || config[0] == '/' {
			continue
		}
		detourTag := ""
		config = unescapeHTMLAmpersand(config)
		failures.Lines++
		read, readOutbounds, readEndpoints := counter, len(outbounds), len(endpoints)
		lineIPv6 := make(map[string]bool)
		brokenChain := false
		var lineFailures NoOutboundsError
		fail := func(chain string, err error, secrets ...string) {
			failures.add(chain, err, secrets...)
			lineFailures.add(chain, err, secrets...)
			// text after the " -> " is a part of the name; a link there is a hop of the chain
			brokenChain = linkScheme(chain) != TextLine
		}

		chains := strings.Split(expandLinks(config), " -> ")
		for i := len(chains) - 1; i >= 0 && !brokenChain; i-- {
			chain1 := chains[i]

			// fmt.Printf("%s", chain)
			chain, _ := decodeBase64IfNeeded(chain1)
			chain = decodeLinkBody(chain)
			if isSubscriptionInfoEntry(chain) {
				continue
			}
			outend, err := processConfig(ctx, chain, useXrayWhenPossible)

			if err != nil {
				fail(chain, err, chain1, config)
				continue
			}
			if via, identity := linkHandshakeVia(chain); via != "" { // the helper of the handoff, see handshake_via.go
				helperOutbounds, helperEndpoints, helperTag, err := handshakeHelpers(via, identity, outend, &counter)
				if err != nil {
					fail(chain, err, chain1, config)
					continue
				}
				if err := setHandshakeDetour(outend, helperTag); err != nil {
					fail(chain, err, chain1, config)
					continue
				}
				limitHandshakePorts(outend, via)
				outbounds = append(outbounds, helperOutbounds...)
				endpoints = append(endpoints, helperEndpoints...)
			}

			if carried, declared := ipv6Hint(chain); declared {
				if outend.outbound != nil {
					lineIPv6[outend.outbound.Tag+" § "+strconv.Itoa(counter)] = carried
				} else if outend.endpoint != nil {
					lineIPv6[outend.endpoint.Tag+" § "+strconv.Itoa(counter)] = carried
				}
			}
			if outend.outbound != nil {
				outend.outbound.Tag += " § " + strconv.Itoa(counter)
				if dialerOpt, ok := outend.outbound.Options.(T.DialerOptionsWrapper); ok {
					d := dialerOpt.TakeDialerOptions()
					d.Detour = option.OutboundReference{Tag: detourTag}
					dialerOpt.ReplaceDialerOptions(d)
				}
				if detourTag != "" {
					disableMasqueScanner(outend.outbound)
				}

				detourTag = outend.outbound.Tag
				outbounds = append(outbounds, *outend.outbound)

			} else if outend.endpoint != nil {
				outend.endpoint.Tag += " § " + strconv.Itoa(counter)
				if dialerOpt, ok := outend.endpoint.Options.(T.DialerOptionsWrapper); ok {
					d := dialerOpt.TakeDialerOptions()
					d.Detour = option.OutboundReference{Tag: detourTag}
					dialerOpt.ReplaceDialerOptions(d)
				}
				if detourTag != "" {
					warpBehindDetour(outend.endpoint)
				}

				detourTag = outend.endpoint.Tag
				endpoints = append(endpoints, *outend.endpoint)

			}

			counter += 1

		}
		if brokenChain {
			// without one of its hops a chain connects another way than its link says, such as straight
			// from the user's address to a server meant to see the hop's: the whole line is left out
			outbounds, endpoints, counter = outbounds[:readOutbounds], endpoints[:readEndpoints], read
		}
		if counter == read {
			skipped.addLine(failures.Lines, config, &lineFailures)
			continue
		}
		for tag, carried := range lineIPv6 {
			if declaredIPv6 == nil {
				declaredIPv6 = make(map[string]bool)
			}
			declaredIPv6[tag] = carried
		}

	}

	if len(outbounds) == 0 && len(endpoints) == 0 {
		return nil, nil, failures
	}

	fullConfig := T.Options{
		Outbounds: outbounds,
		Endpoints: endpoints,
	}
	declareIPv6(&fullConfig, declaredIPv6)

	return &fullConfig, skipped, nil
}

func Ray2Singbox(ctx context.Context, configs string, useXrayWhenPossible bool) (out []byte, err error) {
	convertedData, err := Ray2SingboxOptions(ctx, configs, useXrayWhenPossible)
	if err != nil {
		return nil, err
	}
	// err = libbox.CheckConfigOptions(convertedData)
	// if err != nil {
	// 	return nil, err
	// }
	return convertedData.MarshalJSONContext(ctx)
}
func Ray2SingboxOptions(ctx context.Context, configs string, useXrayWhenPossible bool) (out *option.Options, err error) {
	out, _, err = Ray2SingboxOptionsReport(ctx, configs, useXrayWhenPossible)
	return out, err
}

// Ray2SingboxOptionsReport is Ray2SingboxOptions that also tells which links were left out, so the user can
// be told that the result is not all of what was given.
func Ray2SingboxOptionsReport(ctx context.Context, configs string, useXrayWhenPossible bool) (out *option.Options, skipped *SkippedLinks, err error) {
	defer func() {
		if r := recover(); r != nil {
			out = nil
			stackTrace := make([]byte, 1024)
			s := runtime.Stack(stackTrace, false)
			stackStr := fmt.Sprint(string(stackTrace[:s]))
			// not the links: they carry passwords and addresses, and the error reaches the user and the logs
			err = E.New("Error in Parsing:", r, "Stack trace:", stackStr)

		}
	}()

	configs, _ = decodeBase64IfNeeded(configs)

	return generateConfig(ctx, configs, useXrayWhenPossible)
}

// isSubscriptionInfoEntry reports Hiddify panel entries that only show the subscription's usage and
// expiry in their name (sni=fake_ip_for_sub_link); they are not servers, and the same data comes in
// the subscription-userinfo header.
func isSubscriptionInfoEntry(config string) bool {
	u, err := parseLinkURL(config)
	return err == nil && linkQuery(u.RawQuery).Get("sni") == "fake_ip_for_sub_link"
}
