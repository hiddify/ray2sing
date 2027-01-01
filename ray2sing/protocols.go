package ray2sing

import (
	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
)

// protocol is one kind of proxy and its links, in both directions: how a link becomes an outbound or an
// endpoint, and how that is written as a link again. The two stand next to each other in the protocol's own
// file, so that a parameter added to one is added to the other.
type protocol struct {
	// kind is the sing-box type that write takes, empty for links that are only read.
	kind string
	// schemes are the links that are read, the one that is written first.
	schemes []string

	readOutbound  ParserFunc
	writeOutbound func(*T.Outbound) (*shareLink, error)

	readEndpoint  EndpointParserFunc
	writeEndpoint func(*T.Endpoint) (*shareLink, error)
}

func protocols() []protocol {
	return []protocol{
		{kind: C.TypeVLESS, schemes: []string{"vless://", "svless://"}, readOutbound: VlessSingbox, writeOutbound: writeVlessLink},
		{kind: C.TypeVMess, schemes: []string{"vmess://", "svmess://"}, readOutbound: VmessSingbox, writeOutbound: writeVmessLink},
		{kind: C.TypeTrojan, schemes: []string{"trojan://", "strojan://"}, readOutbound: TrojanSingbox, writeOutbound: writeTrojanLink},
		{kind: C.TypeShadowsocks, schemes: []string{"ss://"}, readOutbound: ShadowsocksSingbox, writeOutbound: writeShadowsocksLink},
		{kind: C.TypeTUIC, schemes: []string{"tuic://"}, readOutbound: TuicSingbox, writeOutbound: writeTuicLink},
		{kind: C.TypeJuicity, schemes: []string{"juicity://"}, readOutbound: JuicitySingbox, writeOutbound: writeJuicityLink},
		{kind: C.TypeGooseRelay, schemes: []string{"gooserelay://"}, readOutbound: GooseRelaySingbox, writeOutbound: writeGooseRelayLink},
		{kind: C.TypeHysteria, schemes: []string{"hysteria://"}, readOutbound: HysteriaSingbox, writeOutbound: writeHysteriaLink},
		{kind: C.TypeHysteria2, schemes: []string{"hysteria2://", "hy2://"}, readOutbound: Hysteria2Singbox, writeOutbound: writeHysteria2Link},
		{kind: C.TypeSSH, schemes: []string{"ssh://"}, readOutbound: SSHSingbox, writeOutbound: writeSshLink},
		{kind: C.TypeNaive, schemes: []string{"naive+https://", "naive+quic://", "naive://"}, readOutbound: NaiveSingbox, writeOutbound: writeNaiveLink},
		{kind: C.TypeAnyTLS, schemes: []string{"anytls://"}, readOutbound: AnyTLSSingbox, writeOutbound: writeAnyTLSLink},
		{kind: C.TypeSnell, schemes: []string{"snell://"}, readOutbound: SnellSingbox, writeOutbound: writeSnellLink},
		{kind: C.TypeDirect, schemes: []string{"direct://"}, readOutbound: DirectSingbox, writeOutbound: writeDirectLink},
		{kind: C.TypeSOCKS, schemes: []string{"socks://", "socks4://", "socks4a://", "socks5://", "socks5h://"}, readOutbound: SocksSingbox, writeOutbound: writeSocksLink},
		{kind: C.TypeHTTP, schemes: []string{"http://", "phttp://"}, readOutbound: HttpSingbox, writeOutbound: writeHttpLink},
		{schemes: []string{"https://", "phttps://"}, readOutbound: HttpsSingbox}, // written by writeHttpLink
		{kind: C.TypeMieru, schemes: []string{"mierus://", "mieru://"}, readOutbound: MieruSingbox, writeOutbound: writeMieruLink},
		{kind: C.TypePsiphon, schemes: []string{"psiphon://"}, readOutbound: PsiphonSingbox, writeOutbound: writePsiphonLink},
		{kind: C.TypeDNSTT, schemes: []string{"dnstt://"}, readOutbound: DnsttSingbox, writeOutbound: writeDnsttLink},
		{kind: C.TypeMasterDNS, schemes: []string{"masterdns://"}, readOutbound: MasterdnsSingbox, writeOutbound: writeMasterdnsLink},
		{kind: C.TypeSoar, schemes: []string{"soar://"}, readOutbound: SoarSingbox, writeOutbound: writeSoarLink},
		{kind: C.TypeMASQUE, schemes: []string{"masque://"}, readOutbound: MasqueSingbox, writeOutbound: writeMasqueLink}, // read by MasqueLinkSingbox
		{kind: C.TypeShadowQUIC, schemes: []string{"sq://", "shadowquic://"}, readOutbound: ShadowQUICSingbox, writeOutbound: writeShadowQUICLink},
		{kind: C.TypeTor, schemes: []string{"tor://"}, readOutbound: TorSingbox, writeOutbound: writeTorLink},

		{kind: C.TypeWireGuard, schemes: []string{"wireguard://", "wg://"}, readEndpoint: AWGSingbox, writeEndpoint: writeWireGuardLink},
		{kind: C.TypeAwg, schemes: []string{"awg://"}, readEndpoint: AWGSingbox, writeEndpoint: writeAwgLink},
		{kind: C.TypeWARP, schemes: []string{"warp://"}, readEndpoint: WarpSingbox, writeEndpoint: writeWarpLink},
		{kind: C.TypeMASQUEClient, writeEndpoint: writeMasqueClientLink}, // a masque:// link, read by MasqueLinkSingbox
		{kind: C.TypeOpenVPNClient, schemes: []string{"ovpn://"}, readEndpoint: OpenVPNSingbox, writeEndpoint: writeOpenVPNLink},
		{kind: C.TypeSSTPClient, schemes: []string{"sstp://"}, readEndpoint: SSTPSingbox, writeEndpoint: writeSstpLink},
		{kind: C.TypeOpenConnect, schemes: []string{"openconnect://"}, readEndpoint: OpenConnectSingbox, writeEndpoint: writeOpenConnectLink},

		// Other apps' ways to write the proxies above, and links that stand for a proxy or a chain of them.
		{schemes: []string{"ssconf://"}, readOutbound: BeepassSingbox},
		{schemes: []string{"slipnet://", "slipnet-enc://"}, readOutbound: SlipnetSingbox},
		{schemes: []string{"dnst://"}, readOutbound: DnstSingbox},
		{schemes: []string{"aether://"}, readOutbound: AetherSingbox},
		{schemes: []string{"[Interface]"}, readEndpoint: AWGSingboxTxt},
		{schemes: []string{"zedsecure://"}, readEndpoint: ZedSecureSingbox},
		{schemes: []string{"vpn://"}, readEndpoint: AmneziaVPNSingbox},

		// The same proxies for the Xray outbound.
		{schemes: []string{"xvless://"}, readOutbound: xrayReader(VlessSingbox)},
		{schemes: []string{"xvmess://"}, readOutbound: xrayReader(VmessSingbox)},
		{schemes: []string{"xtrojan://"}, readOutbound: xrayReader(TrojanSingbox)},
		{schemes: []string{"xdirect://"}, readOutbound: xrayReader(DirectSingbox)},
	}
}

// configTypes and endpointParsers read a link by its scheme; outboundWriters and endpointWriters write one by
// the type of the proxy.
var configTypes, endpointParsers, outboundWriters, endpointWriters = registerProtocols()

func registerProtocols() (
	map[string]ParserFunc, map[string]EndpointParserFunc,
	map[string]func(*T.Outbound) (*shareLink, error), map[string]func(*T.Endpoint) (*shareLink, error),
) {
	outboundReaders, endpointReaders := map[string]ParserFunc{}, map[string]EndpointParserFunc{}
	outboundWriters, endpointWriters := map[string]func(*T.Outbound) (*shareLink, error){}, map[string]func(*T.Endpoint) (*shareLink, error){}
	for _, p := range protocols() {
		for _, scheme := range p.schemes {
			if p.readOutbound != nil {
				outboundReaders[scheme] = p.readOutbound
			}
			if p.readEndpoint != nil {
				endpointReaders[scheme] = p.readEndpoint
			}
		}
		if p.writeOutbound != nil {
			outboundWriters[p.kind] = p.writeOutbound
		}
		if p.writeEndpoint != nil {
			endpointWriters[p.kind] = p.writeEndpoint
		}
	}
	return outboundReaders, endpointReaders, outboundWriters, endpointWriters
}
