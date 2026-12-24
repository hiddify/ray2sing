package ray2sing

import (
	"context"
	"encoding/base64"
	"testing"

	T "github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

func sshOptions(t *testing.T, link string) (string, *T.SSHOutboundOptions) {
	t.Helper()
	options, err := Ray2SingboxOptions(context.Background(), link, false)
	require.NoError(t, err)
	require.Len(t, options.Outbounds, 1)
	return options.Outbounds[0].Tag, options.Outbounds[0].Options.(*T.SSHOutboundOptions)
}

func TestH_SSHUserInfo(t *testing.T) {
	for link, want := range map[string][2]string{
		"ssh://tun,pass,@ssh.example.com:8022#a":        {"tun", "pass"},
		"ssh://tun,p%40ss%2C1,@ssh.example.com:8022#a":  {"tun", "p@ss,1"},
		"ssh://tun,pa,ss,@ssh.example.com:8022#a":       {"tun", "pa,ss"},
		"ssh://tun,pa:ss,@ssh.example.com:8022#a":       {"tun", "pa:ss"},
		"ssh://tun,p@ss,@ssh.example.com:8022#a":        {"tun", "p@ss"},
		"ssh://tun,p/ss,@ssh.example.com:8022#a":        {"tun", "p/ss"},
		"ssh://tun%2Cpass%2C@ssh.example.com:8022#a":    {"tun", "pass"},
		"ssh://tun:pass@ssh.example.com:8022#a":         {"tun", "pass"},
		"ssh://tun:pa,ss,@ssh.example.com:8022#a":       {"tun", "pa,ss,"},
		"ssh://tun,pass,notakey@ssh.example.com:8022#a": {"tun,pass,notakey", ""},
		"ssh://tun,pass@ssh.example.com:8022#a":         {"tun,pass", ""},
	} {
		_, options := sshOptions(t, link)
		require.Equal(t, want, [2]string{options.User, options.Password}, link)
		require.Equal(t, "ssh.example.com", options.Server, link)
		require.EqualValues(t, 8022, options.ServerPort, link)
		require.Empty(t, options.PrivateKey, link)
	}
}

func TestH_SSHCommaName(t *testing.T) {
	tag, _ := sshOptions(t, "ssh://tun,pass,@ssh.example.com:8022#My%20SSH%20%F0%9F%87%B9")
	require.Equal(t, "My SSH 🇹 § 0", tag)
}

func TestH_SSHCommaPrivateKey(t *testing.T) {
	pem := "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----"
	_, options := sshOptions(t, "ssh://tun,,"+base64.StdEncoding.EncodeToString([]byte(pem))+"@ssh.example.com:22#a")
	require.Equal(t, "tun", options.User)
	require.Empty(t, options.Password)
	require.Equal(t, []string{pem + "\n"}, []string(options.PrivateKey))
}

// The core refuses a server for an empty host key, so a link without one has to give none.
func TestH_SSHNoHostKey(t *testing.T) {
	_, options := sshOptions(t, "ssh://tun:pass@ssh.example.com:22#a")
	require.Empty(t, options.HostKey)
}
