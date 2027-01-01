package ray2sing

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

// The way back from a sing-box config to share links. A link is only given out after it was read again and
// compared with the proxy it was written from: what the two do not have in common is told, by the names of the
// options, and a link that would connect to another server or with another login is not given at all.

// ExportedLink is a proxy as a share link.
type ExportedLink struct {
	// Name is the proxy's name, without the number that reading a link gives it.
	Name string
	// Link is its link, or its chain of them ("link -> hop").
	Link string
	// Lost are the options that are not the same when the link is read again, such as "tls.min_version", as
	// links have no place for them. Those of a hop have its number before them, from 1: "hop 1: ...".
	Lost []string
}

// ExportedLinks are the proxies of a config as share links.
type ExportedLinks struct {
	Links []ExportedLink
	// Skipped are the proxies that have no link.
	Skipped SkippedLinks
}

// String is the links, one a line: a subscription.
func (e *ExportedLinks) String() string {
	var lines []string
	for _, link := range e.Links {
		lines = append(lines, link.Link)
	}
	return strings.Join(lines, "\n")
}

// SingboxLinks writes the proxies of a sing-box config as share links, the other half of Ray2SingboxOptions. A
// proxy that only carries others is a hop in their links and has none of its own; groups have none.
func SingboxLinks(options *T.Options) *ExportedLinks {
	exported := &ExportedLinks{}
	p := newProxySet(options)
	p.each(exported.Skipped.Add, func(chain []*OutEnd) error {
		link, err := p.writeChain(chain)
		if err != nil {
			return err
		}
		read, err := readChain(link)
		if err != nil {
			return errors.New("its link can not be read again: " + redactValues(err.Error(), chain))
		}
		lost, err := compareChains(chain, read, nil)
		if err != nil {
			return err
		}
		if _, declared := p.ipv6[chain[0].tag()]; declared && chain[0].kind() == C.TypeVMess {
			lost = append(lost, "ipv6_declared") // the JSON of a vmess link has no place for it
		}
		exported.Links = append(exported.Links, ExportedLink{Name: proxyName(chain[0].tag()), Link: link, Lost: lost})
		return nil
	})
	return exported
}

// XrayConfig writes the proxies of a sing-box config as the outbounds of an Xray config, the other half of
// XrayLinks. lost tells by the name of a proxy what Xray has no place for.
func XrayConfig(options *T.Options) (config map[string]any, lost map[string][]string, skipped SkippedLinks) {
	lost = map[string][]string{}
	outbounds := []any{}
	tags := map[string]string{} // of the outbounds written, by their content and name
	taken := map[string]bool{}
	newProxySet(options).each(skipped.Add, func(chain []*OutEnd) error {
		list := make([]any, len(chain))
		var added []any
		addedTags := map[string]string{}
		adding := map[string]bool{}
		next := ""
		for i := len(chain) - 1; i >= 0; i-- { // each names the one after it
			xray, err := chain[i].xray()
			if err != nil {
				return err
			}
			if next != "" {
				objectIn(objectIn(xray, "streamSettings"), "sockopt")["dialerProxy"] = next
			}
			name := strings.TrimSpace(strings.ReplaceAll(proxyName(chain[i].tag()), "§hide§", ""))
			delete(xray, "tag")
			content := name + "\n" + jsonLine(xray)
			tag, written := tags[content] // a hop is often in a profile by itself too
			if !written {
				tag = name
				for number := 2; taken[tag] || adding[tag]; number++ {
					tag = name + " " + strconv.Itoa(number)
				}
				addedTags[content], adding[tag] = tag, true
				added = append(added, xray)
			}
			xray["tag"] = tag
			list[i], next = xray, tag
		}
		missing, err := xrayLost(chain, list)
		if err != nil {
			return err
		}
		if len(missing) > 0 {
			lost[next] = missing
		}
		for content, tag := range addedTags {
			tags[content], taken[tag] = tag, true
		}
		slices.Reverse(added)
		outbounds = append(outbounds, added...)
		return nil
	})
	return map[string]any{"outbounds": outbounds}, lost, skipped
}

// objectIn is the object at key, a new one when there is none.
func objectIn(from map[string]any, key string) map[string]any {
	object, _ := from[key].(map[string]any)
	if object == nil {
		object = map[string]any{}
		from[key] = object
	}
	return object
}

// xrayLost reads list, the outbounds of chain for Xray, again, and tells what is not the same.
func xrayLost(chain []*OutEnd, list []any) ([]string, error) {
	content, err := json.Marshal(map[string]any{"outbounds": list})
	if err != nil {
		return nil, err
	}
	var config map[string]any
	if err := json.Unmarshal(content, &config); err != nil {
		return nil, err
	}
	if _, isDirect := chain[0].options().(*T.DirectOutboundOptions); isDirect {
		return nil, nil // read only as a whole config, see xrayServerlessLink
	}
	links, skipped, _ := XrayLinks(config)
	head, _, _ := strings.Cut(links, "\n")
	if head == "" {
		return nil, errors.New("its Xray outbound can not be read again: " + skipped.FirstReason)
	}
	read, err := readChain(head)
	if err != nil {
		return nil, errors.New("its Xray outbound can not be read again: " + redactValues(err.Error(), chain))
	}
	lost, err := compareChains(chain, read, asXrayReads)
	if err != nil {
		return nil, err
	}
	for i, item := range chain {
		if options, ok := item.options().(T.OutboundTLSOptionsWrapper); ok {
			if tls := options.TakeOutboundTLSOptions(); tls != nil && tls.Enabled && tls.Insecure && len(tls.CertificateSHA256) == 0 && tls.Reality == nil {
				lost = append(lost, hopName(i)+"tls.insecure") // written, but Xray refuses it since version 26
			}
		}
	}
	sort.Strings(lost)
	return lost, nil
}

func (o *OutEnd) tag() string {
	if o.outbound != nil {
		return o.outbound.Tag
	}
	return o.endpoint.Tag
}

func (o *OutEnd) kind() string {
	if o.outbound != nil {
		return o.outbound.Type
	}
	return o.endpoint.Type
}

func (o *OutEnd) options() any {
	if o.outbound != nil {
		return o.outbound.Options
	}
	return o.endpoint.Options
}

func (o *OutEnd) detour() string {
	if wrapper, ok := o.options().(T.DialerOptionsWrapper); ok {
		return wrapper.TakeDialerOptions().Detour.Tag
	}
	return ""
}

func (o *OutEnd) handshakeDetour() string {
	switch options := o.options().(type) {
	case *T.WARPEndpointOptions:
		if options.MASQUE != nil {
			return options.MASQUE.HandshakeDetour
		}
	case *T.MASQUEOutboundOptions:
		return options.HandshakeDetour
	}
	return ""
}

func (o *OutEnd) xray() (map[string]any, error) {
	if o.outbound != nil {
		return XrayOutbound(o.outbound)
	}
	return XrayEndpoint(o.endpoint)
}

// shareLink writes the link of the proxy alone.
func (o *OutEnd) shareLink() (*shareLink, error) {
	if o.outbound != nil {
		if write := outboundWriters[o.outbound.Type]; write != nil {
			return write(o.outbound)
		}
	} else if write := endpointWriters[o.endpoint.Type]; write != nil {
		return write(o.endpoint)
	}
	return nil, errors.New("it has no link format")
}

// notProxies are the outbounds that are no proxies, and have no link.
var notProxies = map[string]bool{C.TypeSelector: true, C.TypeURLTest: true, C.TypeBalancer: true, C.TypeFallback: true, C.TypeBlock: true, C.TypeDNS: true}

// proxySet is the proxies of a config.
type proxySet struct {
	list  []*OutEnd
	byTag map[string]*OutEnd
	ipv6  map[string]bool
}

func newProxySet(options *T.Options) *proxySet {
	p := &proxySet{byTag: map[string]*OutEnd{}}
	add := func(item *OutEnd) {
		p.byTag[item.tag()] = item
		p.list = append(p.list, item)
	}
	for i := range options.Outbounds {
		if !notProxies[options.Outbounds[i].Type] {
			add(&OutEnd{outbound: &options.Outbounds[i]})
		}
	}
	for i := range options.Endpoints {
		add(&OutEnd{endpoint: &options.Endpoints[i]})
	}
	if options.Experimental != nil && options.Experimental.Monitoring != nil {
		p.ipv6 = options.Experimental.Monitoring.IPv6Declared
	}
	return p
}

// each gives the chain of every proxy to write, the proxy first and the hop it is dialed through after it. A
// proxy that is a hop of one that was written is not given itself.
func (p *proxySet) each(skip func(number int, name string, reason string), write func(chain []*OutEnd) error) {
	isHop, covered := map[*OutEnd]bool{}, map[*OutEnd]bool{}
	for _, item := range p.list {
		isHop[p.byTag[item.detour()]] = true
		isHop[p.byTag[item.handshakeDetour()]] = true
	}
	one := func(number int, item *OutEnd) {
		chain, err := p.chain(item)
		if err == nil {
			err = safely(func() error { return write(chain) })
		}
		covered[item] = true
		if err != nil {
			name := proxyName(item.tag())
			skip(number, name, item.kind()+": "+err.Error())
			return
		}
		for _, hop := range chain {
			covered[hop] = true
			covered[p.byTag[hop.handshakeDetour()]] = true
		}
	}
	for i, item := range p.list {
		if !isHop[item] && !isPlainDirect(item) {
			one(i+1, item)
		}
	}
	for i, item := range p.list { // the hops of proxies that could not be written
		if !covered[item] && !isPlainDirect(item) && !strings.Contains(item.tag(), "§hide§") {
			one(i+1, item)
		}
	}
}

func safely(do func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("it could not be written: %v", r)
		}
	}()
	return do()
}

// redactValues cuts the texts of the options of chain out of message, the error of a parser, which may quote them.
func redactValues(message string, chain []*OutEnd) string {
	var values []string
	var collect func(value any)
	collect = func(value any) {
		switch value := value.(type) {
		case string:
			if len(value) >= 4 {
				values = append(values, value, url.QueryEscape(value))
			}
		case map[string]any:
			for _, item := range value {
				collect(item)
			}
		case []any:
			for _, item := range value {
				collect(item)
			}
		}
	}
	for _, item := range chain {
		if content, err := json.MarshalContext(storedContext(), item.options()); err == nil {
			var decoded any
			_ = json.Unmarshal(content, &decoded)
			collect(decoded)
		}
	}
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	message = linkInText.ReplaceAllString(message, "<link>")
	for _, value := range values {
		message = strings.ReplaceAll(message, value, "<value>")
	}
	return message
}

// isPlainDirect reports a direct outbound that changes nothing: a way, not a proxy.
func isPlainDirect(item *OutEnd) bool {
	options, ok := item.options().(*T.DirectOutboundOptions)
	return ok && options.FinalMask.IsEmpty() && !options.TLSFragment.Enabled
}

const maxChain = 16

// chain is item and the proxies it is dialed through.
func (p *proxySet) chain(item *OutEnd) ([]*OutEnd, error) {
	chain := []*OutEnd{item}
	for tag := item.detour(); tag != ""; {
		hop, found := p.byTag[tag]
		switch {
		case !found:
			return nil, errors.New("the proxy it connects through was not found, or is a group")
		case isPlainDirect(hop):
			return chain, nil
		case len(chain) == maxChain:
			return nil, errors.New("it connects through too many proxies")
		}
		for _, before := range chain {
			if before == hop {
				return nil, errors.New("it connects through itself")
			}
		}
		chain = append(chain, hop)
		tag = hop.detour()
	}
	return chain, nil
}

var tagNumber = regexp.MustCompile(` § [0-9]+$`)

// proxyName is a tag without the number that generateConfig puts after the name of a link.
func proxyName(tag string) string {
	return tagNumber.ReplaceAllString(tag, "")
}

// writeChain writes the links of chain, the nearest hop of each after it.
func (p *proxySet) writeChain(chain []*OutEnd) (string, error) {
	var links []string
	for _, item := range chain {
		link, err := item.shareLink()
		if err != nil {
			return "", err
		}
		name := proxyName(item.tag())
		if item.kind() == C.TypeDNSTT {
			name = strings.TrimSuffix(name, "§hide§") // which its reader adds
		}
		if link.name != "" {
			link.name = name
		}
		if carried, declared := p.ipv6[item.tag()]; declared && item.kind() != C.TypeVMess {
			link.set("ipv6", boolParam(carried))
		}
		if tag := item.handshakeDetour(); tag != "" {
			via, err := handshakeViaText(p.byTag[tag])
			if err != nil {
				return "", err
			}
			link.set("handshake_via", via)
		}
		links = append(links, link.String())
	}
	return strings.Join(links, " -> "), nil
}

// handshakeViaText is the other half of handshakeViaLinks.
func handshakeViaText(helper *OutEnd) (string, error) {
	if helper != nil {
		switch options := helper.options().(type) {
		case *T.PsiphonOutboundOptions:
			if options.EgressRegion != "" {
				return options.EgressRegion, nil
			}
		case *T.SOCKSOutboundOptions:
			if options.Version != "" && options.Version != "5" || options.Detour.Tag != "" { // alone it would connect from another address
				break
			}
			proxy := newShareLink("socks5", "", options.ServerOptions)
			proxy.setLogin(options.Username, options.Password)
			return proxy.String(), nil
		case *T.HTTPOutboundOptions:
			if options.TLS == nil && options.Path == "" && len(options.Headers) == 0 && options.Detour.Tag == "" {
				proxy := newShareLink("http", "", options.ServerOptions)
				proxy.setLogin(options.Username, options.Password)
				return proxy.String(), nil
			}
		case *T.WARPEndpointOptions:
			if options.NAT64 != nil && len(options.NAT64.Prefixes) > 0 {
				return "nat64:" + strings.Join(options.NAT64.Prefixes, ","), nil
			}
		}
	}
	return "", errors.New("a link has no form for the proxy that its handshake goes through")
}

// readChain reads a link or a chain of them as a profile with it is read: the proxy first, then its hops.
func readChain(link string) ([]*OutEnd, error) {
	options, err := Ray2SingboxOptions(context.Background(), link, false)
	if err != nil {
		return nil, err
	}
	p := newProxySet(options)
	var head *OutEnd
	highest := -1
	for _, item := range p.list { // the proxy itself is read last
		number, err := strconv.Atoi(strings.TrimPrefix(tagNumber.FindString(item.tag()), " § "))
		if err == nil && number > highest {
			head, highest = item, number
		}
	}
	if head == nil {
		return nil, errors.New("no proxy")
	}
	return p.chain(head)
}

func hopName(index int) string {
	if index == 0 {
		return ""
	}
	return "hop " + strconv.Itoa(index) + ": "
}

// compareChains tells the options in which read is not written; prepare, when given, changes both first.
func compareChains(written, read []*OutEnd, prepare func(any)) ([]string, error) {
	if len(written) != len(read) {
		return nil, errors.New("its link is read as another chain")
	}
	var lost []string
	for i := range written {
		differences, err := compareProxies(written[i], read[i], prepare)
		if err != nil {
			return nil, err
		}
		unchecked := connectsUnchecked(read[i])
		for _, name := range differences {
			if unchecked && pinOptions[name] {
				return nil, errors.New("a link has no form for its " + name + ", and without it nothing tells its server from another")
			}
			if essentialOptions[name] {
				return nil, errors.New("a link has no form for its " + name)
			}
			lost = append(lost, hopName(i)+name)
		}
	}
	return lost, nil
}

// essentialOptions are those without which a proxy is another one: it would connect to another server, or be
// refused by its own.
var essentialOptions = map[string]bool{
	"type": true, "server": true, "server_port": true, "uuid": true, "password": true, "username": true, "method": true, "private_key": true,
	"psk": true, "userkey": true, "user": true, "auth_str": true, "auth": true, "encryption": true, "flow": true, "peers": true, "tunnel_key": true,
	"domain": true, "domains": true, "pubkey": true, "public_key": true, "key": true, "portBindings": true, "version": true, "obfs": true, "obfs.type": true,
	"obfs.password": true, "plugin": true, "plugin_opts": true, "transport.type": true, "transport.path": true, "transport.host": true,
	"transport.service_name": true, "tls.enabled": true, "tls.reality": true, "tls.reality.public_key": true, "tls.reality.short_id": true,
	"detour": true, "servers": true, "static_key": true, "tls.client_certificate": true, "tls.client_key": true, "tls.control_wrap": true,
	"private_key_path": true, "private_key_passphrase": true, "headers.Authorization": true, "headers.Proxy-Authorization": true,
}

// pinOptions tell the server's certificate. They count with insecure too, which then is no risk.
var pinOptions = map[string]bool{"tls.certificate_sha256": true, "tls.certificate_public_key_sha256": true}

// connectsUnchecked says whether the proxy takes any certificate.
func connectsUnchecked(item *OutEnd) bool {
	wrapper, ok := item.options().(T.OutboundTLSOptionsWrapper)
	if !ok {
		return false
	}
	tls := wrapper.TakeOutboundTLSOptions()
	return tls != nil && tls.Insecure
}

func compareProxies(written, read *OutEnd, prepare func(any)) ([]string, error) {
	a, err := comparableFields(written, prepare)
	if err != nil {
		return nil, err
	}
	b, err := comparableFields(read, prepare)
	if err != nil {
		return nil, err
	}
	var names []string
	compareValues("", a, b, &names)
	sort.Strings(names)
	return names, nil
}

// comparableFields is the options of a proxy as decoded JSON, with what does not tell a proxy from another left out
// and the defaults of the core filled in.
func comparableFields(item *OutEnd, prepare func(any)) (map[string]any, error) {
	var options T.Options
	if item.outbound != nil {
		options.Outbounds = []T.Outbound{*item.outbound}
	} else {
		options.Endpoints = []T.Endpoint{*item.endpoint}
	}
	content, err := json.MarshalContext(storedContext(), &options)
	if err != nil {
		return nil, err
	}
	// reading fills in the defaults of some options; it is also a copy, for prepare
	var copied T.Options
	if err := json.UnmarshalContext(storedContext(), content, &copied); err != nil {
		return nil, err
	}
	var value any
	if item.outbound != nil {
		if prepare != nil {
			prepare(copied.Outbounds[0].Options)
		}
		value = &copied.Outbounds[0]
	} else {
		if prepare != nil {
			prepare(copied.Endpoints[0].Options)
		}
		value = &copied.Endpoints[0]
	}
	if content, err = json.MarshalContext(storedContext(), value); err != nil {
		return nil, err
	}
	var fields map[string]any
	if err := json.Unmarshal(content, &fields); err != nil {
		return nil, err
	}
	fillDefaults(fields)
	return fields, nil
}

// compareValues adds to names the paths at which a and b are not the same. A value that is missing is the same
// as an empty one.
func compareValues(path string, a, b any, names *[]string) {
	if isEmptyValue(a) && isEmptyValue(b) || reflect.DeepEqual(a, b) {
		return
	}
	join := func(key string) string {
		if path == "" {
			return key
		}
		return path + "." + key
	}
	objectA, isObjectA := a.(map[string]any)
	objectB, isObjectB := b.(map[string]any)
	if (isObjectA || isEmptyValue(a)) && (isObjectB || isEmptyValue(b)) {
		keys := map[string]bool{}
		for key := range objectA {
			keys[key] = true
		}
		for key := range objectB {
			keys[key] = true
		}
		for key := range keys {
			compareValues(join(key), objectA[key], objectB[key], names)
		}
		return
	}
	*names = append(*names, path)
}

func isEmptyValue(value any) bool {
	switch value := value.(type) {
	case nil:
		return true
	case string:
		return value == ""
	case bool:
		return !value
	case float64:
		return value == 0
	case []any:
		return len(value) == 0
	case map[string]any:
		for _, item := range value {
			if !isEmptyValue(item) {
				return false
			}
		}
		return true
	}
	return false
}

// transportALPN is the ALPN that the core gives a transport whose TLS has none.
var transportALPN = map[string]string{
	C.V2RayTransportTypeWebsocket: "http/1.1", C.V2RayTransportTypeHTTPUpgrade: "http/1.1", C.V2RayTransportTypeGRPC: "h2", C.V2RayTransportTypeQUIC: "h3",
}

// requestPath is path as the client sends it: with a slash before it and escaped. sorted is for a query that the reader of a
// link puts in order, as it takes the early data out of it.
func requestPath(path string, sorted bool) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	parsed, err := url.Parse(escapeBadPercent(path))
	if err != nil {
		return path
	}
	if sorted {
		parsed.RawQuery = parsed.Query().Encode()
	}
	return parsed.String()
}

// fillDefaults writes in fields what the core does with an option that is not there, where a link always gives
// it a value, and leaves out what it does not use.
func fillDefaults(fields map[string]any) {
	for _, key := range []string{"tag", "detour", "field_errors"} {
		delete(fields, key)
	}
	usual := func(object map[string]any, key string, value any) {
		if object != nil && isEmptyValue(object[key]) {
			object[key] = value
		}
	}
	object := func(from map[string]any, key string) map[string]any {
		value, _ := from[key].(map[string]any)
		return value
	}
	text := func(from map[string]any, key string) string {
		value, _ := from[key].(string)
		return value
	}
	lines := func(from map[string]any, key string) string {
		switch value := from[key].(type) {
		case string:
			return value
		case []any:
			var parts []string
			for _, item := range value {
				parts = append(parts, fmt.Sprint(item))
			}
			return strings.Join(parts, "\n")
		}
		return ""
	}
	delete(object(fields, "finalmask"), "quicParams") // not used, see option.FinalMaskOptions

	if multiplex := object(fields, "multiplex"); multiplex["enabled"] != true {
		delete(fields, "multiplex")
	} else {
		usual(multiplex, "protocol", defaultMuxProtocol)
	}
	transport := object(fields, "transport")
	switch text(transport, "type") {
	case C.V2RayTransportTypeRaw:
		delete(fields, "transport")
	case C.V2RayTransportTypeWebsocket:
		if isEmptyValue(transport["max_early_data"]) {
			delete(transport, "early_data_header_name")
		}
		usual(transport, "path", "/")
		transport["path"] = requestPath(text(transport, "path"), !isEmptyValue(transport["max_early_data"]))
	case C.V2RayTransportTypeHTTPUpgrade:
		headers := object(transport, "headers")
		for name := range headers {
			if strings.EqualFold(name, "host") {
				usual(transport, "host", lines(headers, name))
				delete(headers, name)
			}
		}
		usual(transport, "path", "/")
		transport["path"] = requestPath(text(transport, "path"), false)
	case C.V2RayTransportTypeHTTP:
		usual(transport, "path", "/")
	}
	server := text(fields, "server")
	for _, tls := range []map[string]any{object(fields, "tls"), object(object(transport, "download"), "tls")} {
		if tls == nil {
			continue
		}
		if utls := object(tls, "utls"); utls["enabled"] != true {
			delete(tls, "utls")
		} else {
			usual(utls, "fingerprint", "chrome")
		}
		if object(tls, "reality")["enabled"] != true {
			delete(tls, "reality")
		}
		if ech := object(tls, "ech"); ech["enabled"] != true {
			delete(tls, "ech")
		} else if config := lines(ech, "config"); config != "" {
			ech["config"] = echConfigText([]string{config})
		}
	}
	if tls := object(fields, "tls"); tls != nil && server != "" {
		if tls["enabled"] == false || tls["enabled"] == nil {
			if text(fields, "type") != C.TypeOpenVPNClient {
				delete(fields, "tls")
			}
		} else {
			if tls["disable_sni"] != true {
				usual(tls, "server_name", server)
			}
			if alpn := transportALPN[text(transport, "type")]; alpn != "" {
				usual(tls, "alpn", alpn) // a list of one is written as the item
			}
			if isIPOnly(text(tls, "server_name")) { // never sent
				delete(tls, "disable_sni")
			}
		}
	}

	switch text(fields, "type") {
	case C.TypeVLESS:
		if _, set := fields["packet_encoding"]; !set {
			fields["packet_encoding"] = "xudp"
		}
	case C.TypeVMess:
		usual(fields, "security", "auto")
		delete(fields, "authenticated_length") // the client chooses it, any server takes both
	case C.TypeSOCKS:
		usual(fields, "version", "5")
	case C.TypeTUIC:
		usual(fields, "heartbeat", "10s")
	case C.TypeSSH:
		usual(fields, "udp_over_tcp", true) // a link always has it, and a server without it loses nothing
		var keys []any
		for _, key := range sshPrivateKeys([]string{lines(fields, "private_key")}) {
			keys = append(keys, strings.Join(strings.Fields(key), "\n"))
		}
		fields["private_key"] = keys
	case C.TypeWireGuard, C.TypeAwg, C.TypeWARP:
		usual(fields, "mtu", float64(defaultWireGuardMTU))
		if text(fields, "type") == C.TypeWARP {
			masque := object(fields, "masque")
			switch {
			case masque["enabled"] == true: // the older way to say it
				usual(fields, "mode", "masque")
			case object(fields, "awg") != nil:
				usual(fields, "mode", "awg")
			default:
				usual(fields, "mode", "wg")
			}
			delete(masque, "enabled")
		}
		if masque := object(fields, "masque"); text(masque, "handshake_detour") != "" {
			masque["handshake_detour"] = "helper" // another tag when it is read
		}
	case C.TypeMASQUE:
		if text(fields, "handshake_detour") != "" {
			fields["handshake_detour"] = "helper"
		}
	case C.TypeDNSTT, C.TypeMasterDNS, C.TypeSoar:
		if fields["smart_pool"] == nil {
			fields["smart_pool"] = map[string]any{"enabled": true}
		}
	case C.TypeOpenConnect:
		if !strings.Contains(server, "://") && !portAtEnd.MatchString(server) {
			fields["server"] = server + ":443"
		}
		usual(fields, "flavor", "anyconnect")
	case C.TypeOpenVPNClient:
		usual(fields, "mode", "tls")
		tls := object(fields, "tls")
		for _, from := range []map[string]any{fields, tls, object(tls, "control_wrap")} {
			for _, key := range []string{"static_key", "certificate", "client_certificate", "client_key", "key"} {
				if value := lines(from, key); value != "" {
					from[key] = strings.Join(strings.Fields(value), "\n")
				}
			}
		}
	}
}

// asXrayReads gives options the form they have when their Xray outbound is read: what are options of a
// Hysteria2 outbound here, and the fragment of the ClientHello, are finalmasks there.
func asXrayReads(options any) {
	if hysteria2, ok := options.(*T.Hysteria2OutboundOptions); ok {
		if mask, err := hysteria2XrayMask(hysteria2); err == nil {
			hysteria2.FinalMask = mask
			hysteria2.Obfs, hysteria2.ServerPorts, hysteria2.HopInterval, hysteria2.HopIntervalMax = nil, nil, 0, 0
		}
		if hysteria2.TLS != nil && len(hysteria2.TLS.ALPN) == 1 && hysteria2.TLS.ALPN[0] == "h3" {
			hysteria2.TLS.ALPN = nil // the only one there is
		}
	}
	wrapper, ok := options.(T.DialerOptionsWrapper)
	if !ok {
		return
	}
	dialer := wrapper.TakeDialerOptions()
	if fragment := fragmentMask(dialer.TLSFragment); fragment != nil {
		mask := T.FinalMaskOptions{}
		if dialer.FinalMask != nil {
			mask = *dialer.FinalMask
		}
		mask.TCP = append([]T.FinalMaskItem{*fragment}, mask.TCP...)
		dialer.FinalMask, dialer.TLSFragment = &mask, T.TLSFragmentOptions{}
	}
	wrapper.ReplaceDialerOptions(dialer)
}
