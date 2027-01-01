package ray2sing

import (
	T "github.com/sagernet/sing-box/option"

	"strings"
)

// splitSSHCommaUser reads the user part some apps write as "user,password,key" instead of "user:password",
// with the private key in base64 or left empty. The password may have a comma or a colon itself. What is
// not surely this form (the last field is neither empty nor a key) is left as it is.
func splitSSHCommaUser(u *UrlSchema) (privateKey string) {
	user, _, ok := strings.Cut(u.Username, ",")
	if !ok || user == "" {
		return ""
	}
	info := u.Username
	if u.Password != "" { // the password has a colon, which the URL parser took for the separator
		info += ":" + u.Password
	}
	first, last := len(user), strings.LastIndex(info, ",")
	if first == last {
		return ""
	}
	if key := strings.TrimSpace(info[last+1:]); key != "" {
		decoded, err := decodeBase64FaultTolerant(key)
		if err != nil || !strings.Contains(decoded, "PRIVATE KEY-----") {
			return ""
		}
		privateKey = decoded
	}
	u.Username, u.Password = user, info[first+1:last]
	return privateKey
}

// SSHSingbox reads an ssh:// link:
//
//	ssh://<user>:<password>@<server>:<port>?pk=<private keys>&hk=<host keys>#<name>
//	ssh://<user>,<password>,<private key in base64>@<server>:<port>#<name>
func SSHSingbox(sshURL string) (*T.Outbound, error) {
	u, err := ParseUrl(sshURL, 22)
	if err != nil {
		return nil, err
	}
	decoded := u.Params
	prefix := "-----BEGIN OPENSSH PRIVATE KEY-----"
	suffix := "-----END OPENSSH PRIVATE KEY-----"

	privkeys := strings.Split(decoded["pk"], ",")
	if len(privkeys) == 1 && privkeys[0] == "" {
		privkeys = []string{}
	}
	if key := splitSSHCommaUser(u); key != "" {
		privkeys = append(privkeys, key)
	}
	for i := 0; i < len(privkeys); i++ {
		if strings.Contains(privkeys[i], "-----BEGIN ") && !strings.Contains(privkeys[i], prefix) {
			// a complete PEM of another format (PKCS#1, PKCS#8, EC) is kept as it is
			privkeys[i] = strings.TrimSpace(privkeys[i]) + "\n"
			continue
		}
		body := strings.ReplaceAll(privkeys[i], prefix, "")
		body = strings.ReplaceAll(body, suffix, "")
		body = strings.TrimSpace(body)
		privkeys[i] = prefix + "\n" + body + "\n" + suffix + "\n"
	}

	var hostkeys []string // none without hk: the core refuses a server with an empty host key
	if decoded["hk"] != "" {
		hostkeys = strings.Split(decoded["hk"], ",")
	}

	result := T.Outbound{
		Type: "ssh",
		Tag:  u.Name,
		Options: &T.SSHOutboundOptions{
			ServerOptions: u.GetServerOption(),
			User:          u.Username,
			Password:      u.Password,
			PrivateKey:    privkeys,
			HostKey:       hostkeys,
			UDPOverTCP: &T.UDPOverTCPOptions{
				Enabled: true,
			},
		},
	}
	return &result, nil
}

// writeSshLink is the other half of SSHSingbox. Only keys in the config have a place in a link, not those in files.
func writeSshLink(out *T.Outbound) (*shareLink, error) {
	options, err := optionsOf[T.SSHOutboundOptions](out.Options)
	if err != nil {
		return nil, err
	}
	link := newShareLink("ssh", out.Tag, options.ServerOptions)
	link.setLogin(options.User, options.Password)
	link.setList("pk", sshPrivateKeys(options.PrivateKey))
	link.setList("hk", options.HostKey)
	link.setFinalMask(options.FinalMask, nil)
	return link, nil
}

// sshPrivateKeys are the PEM keys in lines, which has a key an item, or a line of one.
func sshPrivateKeys(lines []string) []string {
	var keys []string
	for _, part := range strings.SplitAfter(strings.Join(lines, "\n"), "PRIVATE KEY-----") {
		if strings.Contains(part, "-----BEGIN ") || len(keys) == 0 {
			if strings.TrimSpace(part) != "" {
				keys = append(keys, part)
			}
		} else {
			keys[len(keys)-1] += part
		}
	}
	for i := range keys {
		keys[i] = strings.TrimSpace(keys[i])
	}
	return keys
}
