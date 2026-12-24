package ray2sing

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// zedSecurePayload is what a zedsecure:// link carries in base64: a name and one server, whose kind
// tells how its settings are read.
type zedSecurePayload struct {
	Name   string `json:"n"`
	Source struct {
		Kind     string          `json:"kind"`
		Settings json.RawMessage `json:"settings"`
	} `json:"s"`
}

// zedSecureIKEv2 are the settings of kind "ikev2".
type zedSecureIKEv2 struct {
	Server        string `json:"server"`
	RemoteID      string `json:"remoteId"`
	LocalID       string `json:"localId"`
	AuthType      string `json:"authType"` // eap_mschapv2 (when left out), psk, certificate or eap_tls
	Username      string `json:"username"`
	Password      string `json:"password"`
	PSK           string `json:"psk"`
	CACertPEM     string `json:"caCertPem"`
	UserCertAlias string `json:"userCertAlias"` // the name of a certificate in the key store of one phone
	UserCertPEM   string `json:"userCertPem"`
	UserKeyPEM    string `json:"userKeyPem"`
	IKEProposal   string `json:"ikeProposal"`
	ESPProposal   string `json:"espProposal"`
	MTU           uint32 `json:"mtu"`
}

// zedSecureSealedPrefix starts a secret that the ZedSecure app encrypted for itself.
const zedSecureSealedPrefix = "zsx:"

// ZedSecureSingbox reads a zedsecure:// link, the share link of the ZedSecure app that other apps use
// too, into an ikev2-client endpoint:
//
//	zedsecure://BASE64URL({"v":1,"n":"<name>","s":{"kind":"ikev2","settings":{"server":"…",…}}})#<name>
//
// Of the kinds of server such a link may have, only ikev2 is read.
func ZedSecureSingbox(link string) (*T.Endpoint, error) {
	body, fragment, _ := strings.Cut(strings.TrimPrefix(link, "zedsecure://"), "#")
	decoded, err := decodeBase64FaultTolerant(strings.TrimRight(strings.TrimSpace(body), "=/"))
	if err != nil {
		return nil, errors.New("zedsecure link: the payload is not base64")
	}
	var payload zedSecurePayload
	// the errors of json may quote a value, which can be a secret
	if json.Unmarshal([]byte(decoded), &payload) != nil {
		return nil, errors.New("zedsecure link: the payload is not valid JSON")
	}
	if payload.Source.Kind != "ikev2" {
		return nil, fmt.Errorf("zedsecure link: only ikev2 is supported, not %q", payload.Source.Kind)
	}
	var settings zedSecureIKEv2
	if json.Unmarshal(payload.Source.Settings, &settings) != nil {
		return nil, errors.New("zedsecure link: the ikev2 settings are not valid")
	}
	options, err := settings.options()
	if err != nil {
		return nil, fmt.Errorf("zedsecure link: %w", err)
	}

	name := strings.TrimSpace(payload.Name)
	if name == "" {
		if name, err = url.PathUnescape(fragment); err != nil {
			name = fragment
		}
	}
	if name == "" {
		name = options.Server
	}
	return &T.Endpoint{Type: C.TypeIKEv2Client, Tag: name, Options: options}, nil
}

func (s zedSecureIKEv2) options() (*T.IKEv2ClientEndpointOptions, error) {
	server := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s.Server), "["), "]")
	if server == "" {
		return nil, errors.New("the server is missing")
	}
	options := &T.IKEv2ClientEndpointOptions{
		ServerOptions:        T.ServerOptions{Server: server}, // the port is always that of IKE
		IKEv2EndpointOptions: T.IKEv2EndpointOptions{MTU: s.MTU},
		IKEv2ProtocolOptions: T.IKEv2ProtocolOptions{
			IKEProposals: ikev2Proposals(s.IKEProposal, true),
			ESPProposals: ikev2Proposals(s.ESPProposal, false),
		},
		LocalID:     ikev2Identity(s.LocalID),
		RemoteID:    ikev2Identity(s.RemoteID),
		Certificate: pemOption(s.CACertPEM),
	}
	// the core takes one way to sign in, and the link may have what is left of another
	switch s.AuthType {
	case "", "eap_mschapv2":
		if strings.TrimSpace(s.Username) == "" || s.Password == "" {
			return nil, errors.New("the username or the password is missing")
		}
		options.Username, options.Password = strings.TrimSpace(s.Username), s.Password
	case "psk":
		if s.PSK == "" {
			return nil, errors.New("the pre-shared key is missing")
		}
		options.PreSharedKey = s.PSK
	case "certificate", "eap_tls":
		if strings.TrimSpace(s.UserCertPEM) == "" || strings.TrimSpace(s.UserKeyPEM) == "" {
			if s.UserCertAlias != "" {
				return nil, errors.New("the user certificate is in the key store of another device, not in the link")
			}
			return nil, errors.New("the user certificate or its key is missing")
		}
		options.ClientCertificate, options.ClientKey = pemOption(s.UserCertPEM), pemOption(s.UserKeyPEM)
	default:
		return nil, fmt.Errorf("the authentication %q is not supported", s.AuthType)
	}
	for _, secret := range []string{options.Password, options.PreSharedKey, strings.Join(options.ClientKey, "")} {
		if strings.HasPrefix(secret, zedSecureSealedPrefix) {
			return nil, errors.New("the secret is encrypted for the ZedSecure app")
		}
	}
	return options, nil
}

func pemOption(pem string) badoption.Listable[string] {
	if pem = strings.TrimSpace(pem); pem == "" {
		return nil
	}
	return badoption.Listable[string]{pem}
}

var distinguishedName = regexp.MustCompile(`^[A-Za-z]+\s*=`)

// ikev2Identity marks a distinguished name ("CN=…") as the core wants it; else it is taken as a domain.
func ikev2Identity(id string) string {
	id = strings.TrimSpace(id)
	if distinguishedName.MatchString(id) {
		return "dn:" + id
	}
	return id
}

// ikev2Proposals splits proposals written as strongSwan has them ("aes256-sha256-modp2048,aes128-…!"). An
// IKE one may leave out what the core asks for: the PRF of an AEAD cipher, taken from the hash next
// to it as strongSwan does, and the key exchange.
func ikev2Proposals(text string, ike bool) []string {
	var proposals []string
	for _, proposal := range strings.Split(strings.ToLower(text), ",") {
		tokens := strings.FieldsFunc(proposal, func(r rune) bool { return r == '-' || r == ' ' || r == '!' })
		if len(tokens) == 0 {
			continue
		}
		if ike {
			tokens = completeIKEProposal(tokens)
		}
		proposals = append(proposals, strings.Join(tokens, "-"))
	}
	return proposals
}

func completeIKEProposal(tokens []string) []string {
	var aead, prf, keyExchange bool
	var hashes []string
	for _, token := range tokens {
		switch {
		case strings.Contains(token, "gcm"), strings.HasPrefix(token, "chacha20"):
			aead = true
		case strings.HasPrefix(token, "prf"):
			prf = true
		case strings.HasPrefix(token, "sha"):
			hash := strings.TrimPrefix(token, "sha2_")
			if hash = strings.TrimPrefix(hash, "sha"); hash == "" {
				hash = "1"
			}
			hashes = append(hashes, "prfsha"+hash)
		case strings.HasPrefix(token, "modp"), strings.HasPrefix(token, "ecp"), strings.HasSuffix(token, "25519") && !strings.HasPrefix(token, "ke"):
			keyExchange = true
		}
	}
	if aead && !prf {
		if len(hashes) == 0 {
			hashes = []string{"prfsha256", "prfsha384"}
		}
		tokens = append(tokens, hashes...)
	}
	if !keyExchange {
		tokens = append(tokens, "modp2048", "ecp256", "curve25519")
	}
	return tokens
}
