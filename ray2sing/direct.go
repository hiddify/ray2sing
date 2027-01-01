package ray2sing

import (
	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
)

func DirectSingbox(url string) (*T.Outbound, error) {
	u, err := ParseUrl(url, 0)
	if err != nil {
		return nil, err
	}

	out := &T.Outbound{
		Type: C.TypeDirect,
		Tag:  u.Name,
		Options: &T.DirectOutboundOptions{
			DialerOptions: getDialerOptions(u.Params),
		},
	}
	return out, nil
}

// writeDirectLink is the other half of DirectSingbox.
func writeDirectLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.DirectOutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := &shareLink{scheme: "direct", name: out.Tag}
	link.setDialer(options.DialerOptions)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}
