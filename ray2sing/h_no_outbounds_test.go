package ray2sing

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// Lines that give no outbound tell why: the kinds of link not supported and the first error of a
// supported one, and no part of a link (it carries the password and the address). Before, every
// such content failed with "No outbounds found".
func TestH_NoOutboundsTellsWhy(t *testing.T) {
	_, err := GenerateConfigLite("some plain words here\nhapp://crypt3/c2VjcmV0LWJsb2I\nhapp://crypt3/YW5vdGhlcg\nvless://secretuuid@secret-host.example:notaport?type=tcp#name", false)
	var why *NoOutboundsError
	require.True(t, errors.As(err, &why), "%v", err)
	require.Equal(t, 3, why.Lines, "text before the first link is dropped")
	require.Equal(t, map[string]int{"happ://": 2}, why.Unsupported)
	require.Equal(t, 1, why.Failed)
	require.Equal(t, "vless://", why.FirstScheme)
	require.NotEmpty(t, why.FirstError)
	for _, secret := range []string{"secretuuid", "secret-host", "c2VjcmV0", "plain words"} {
		require.NotContains(t, err.Error(), secret)
	}
	require.Contains(t, err.Error(), "2 happ://")

	_, err = GenerateConfigLite("<html><body>Please log in</body></html>", false)
	require.True(t, errors.As(err, &why))
	require.Equal(t, map[string]int{TextLine: 1}, why.Unsupported)
	require.Contains(t, err.Error(), "1 not a link")
	require.NotContains(t, err.Error(), "log in")

	_, err = GenerateConfigLite("", false)
	require.True(t, errors.As(err, &why))
	require.Equal(t, "no links found", err.Error())
}
