package ray2sing

import (
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
)

func PsiphonSingbox(url string) (*T.Outbound, error) {
	u, err := ParseUrl(url, 0)
	if err != nil {
		return nil, err
	}
	opts := T.PsiphonOutboundOptions{
		// ServerOptions: u.GetServerOption(),
		EgressRegion:                       psiphonRegion(getOneOfN(u.Params, "", "region", "egress_region")),
		RemoteServerListURL:                getOneOfN(u.Params, "", "remote_server_list_url"),
		RemoteServerListDownloadFilename:   getOneOfN(u.Params, "", "remote_server_list_download_filename"),
		RemoteServerListSignaturePublicKey: getOneOfN(u.Params, "", "remote_server_list_signature_public_key"),
		Scanner:                            psiphonScanner(u.Params),
	}
	opts.PsiphonModeOptions = T.PsiphonModeOptions{
		ProtocolMode:                 psiphonMode(getOneOfN(u.Params, "", "protocol_mode", "mode", "psiphon_mode")),
		InproxyPersonalCompartmentID: getOneOfN(u.Params, "", "inproxy_personal_compartment_id", "compartment_id", "conduit"),
		ObfuscatedServerListRootURL:  getOneOfN(u.Params, "", "obfuscated_server_list_root_url", "osl_root_url"),
	}
	out := &T.Outbound{
		Type:    C.TypePsiphon,
		Tag:     u.Name,
		Options: &opts,
	}

	return out, nil
}

// psiphonRegion is a link's region as the outbound takes it: a two-letter country code in upper
// case, or empty for any (auto, all, any or nothing), which a region of another form would fail.
func psiphonRegion(value string) string {
	value = strings.ToUpper(strings.TrimSpace(value))
	if len(value) != 2 || value[0] < 'A' || value[0] > 'Z' || value[1] < 'A' || value[1] > 'Z' {
		return ""
	}
	return value
}

// psiphonMode is a link's protocol mode (Aether's --psiphon-mode): auto, cdn, direct or inproxy; another value is
// left out, as an unknown one would fail the config.
func psiphonMode(value string) string {
	switch value = strings.ToLower(strings.TrimSpace(value)); value {
	case "auto", "cdn", "direct", "inproxy":
		return value
	}
	return ""
}

// writePsiphonLink is the other half of PsiphonSingbox.
func writePsiphonLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.PsiphonOutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := &shareLink{scheme: "psiphon", name: out.Tag}
	link.set("region", options.EgressRegion)
	link.set("mode", options.ProtocolMode)
	link.set("compartment_id", options.InproxyPersonalCompartmentID)
	link.set("osl_root_url", options.ObfuscatedServerListRootURL)
	link.set("remote_server_list_url", options.RemoteServerListURL)
	link.set("remote_server_list_download_filename", options.RemoteServerListDownloadFilename)
	link.set("remote_server_list_signature_public_key", options.RemoteServerListSignaturePublicKey)
	if scanner := options.Scanner; scanner != nil {
		if scanner.Enabled != nil {
			link.set("scanner", boolParam(*scanner.Enabled))
		}
		link.setList("scan_sets", scanner.Sets)
		link.setPrefixes("scan_cidrs", scanner.CIDRs)
		link.setList("scan_sni", scanner.ServerNames)
		link.setInt("scan_candidates", scanner.Candidates)
		link.setInt("scan_count", scanner.Count)
		link.setInt("scan_concurrency", scanner.Concurrency)
		link.setDuration("scan_timeout", scanner.Timeout)
		link.setDuration("max_rtt", scanner.MaxRTT)
		link.setEdgeSearch(scanner.EdgeSearchOptions)
	}
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
