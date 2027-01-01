package ray2sing

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/sagernet/sing-box/option"
)

// The structs below take snake_case keys: xrayExtraToSnake converts the camelCase keys that Xray
// writes in an XHTTP extra (xPaddingKey, scMaxEachPostBytes, noGRPCHeader, downloadSettings, ...)
// to the snake_case keys of the sing-box options (x_padding_key, sc_max_each_post_bytes,
// no_grpc_header, download_settings, ...). encoding/json matches keys without regard to case but
// not to underscores, so before this only one-word keys (path, host, headers) were read.

// xrayExtraToSnake returns extra with every object key in snake_case, except the header names
// under "headers", which are kept as written.
func xrayExtraToSnake(extra []byte) ([]byte, error) {
	var value any
	if err := json.Unmarshal(extra, &value); err != nil {
		return nil, err
	}
	return json.Marshal(snakeKeys(value))
}

func snakeKeys(value any) any {
	switch value := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(value))
		for key, item := range value {
			key = camelToSnake(key)
			if key == "headers" {
				out[key] = item
				continue
			}
			out[key] = snakeKeys(item)
		}
		if params, ok := out["h2_params"].(map[string]any); ok {
			h2Durations(params)
		}
		return out
	case []any:
		for i, item := range value {
			value[i] = snakeKeys(item)
		}
	}
	return value
}

// h2Durations writes the durations of Xray's h2Params, numbers of nanoseconds, as sing-box takes them.
func h2Durations(params map[string]any) {
	for _, key := range []string{"send_ping_timeout", "ping_timeout", "write_byte_timeout"} {
		if nanoseconds, ok := params[key].(float64); ok {
			params[key] = time.Duration(nanoseconds).String()
		}
	}
}

// camelToSnake turns xPaddingKey into x_padding_key, noGRPCHeader into no_grpc_header and
// hMaxRequestTimes into h_max_request_times; a snake_case key is returned unchanged.
func camelToSnake(key string) string {
	runes := []rune(key)
	var out strings.Builder
	for i, r := range runes {
		if unicode.IsUpper(r) {
			previousLower := i > 0 && (unicode.IsLower(runes[i-1]) || unicode.IsDigit(runes[i-1]))
			acronymEnd := i > 0 && unicode.IsUpper(runes[i-1]) && i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if (previousLower || acronymEnd) && runes[i-1] != '_' {
				out.WriteByte('_')
			}
			r = unicode.ToLower(r)
		}
		out.WriteRune(r)
	}
	return out.String()
}

type XHTTPExtra struct {
	option.V2RayXHTTPBaseOptions
	DownloadSettings *DownloadSettings `json:"download_settings,omitempty"`
}

type DownloadSettings struct {
	option.V2RayXHTTPBaseOptions
	Address         string         `json:"address,omitempty"`
	Port            int            `json:"port,omitempty"`
	Security        string         `json:"security,omitempty"`
	TLSSettings     *TLSConfig     `json:"tls_settings"`
	REALITYSettings *REALITYConfig `json:"reality_settings"`
	// Xray/hiddifypanel nest the download leg's path/host/mode/headers here
	XHTTPSettings *option.V2RayXHTTPBaseOptions `json:"xhttp_settings,omitempty"`
}

type TLSConfig struct {
	Insecure bool `json:"allow_insecure"`
	// Certs                   []*TLSCertConfig `json:"certificates"`
	ServerName string   `json:"server_name"`
	ALPN       []string `json:"alpn"`
	// EnableSessionResumption bool     `json:"enableSessionResumption"`
	// DisableSystemRoot       bool             `json:"disableSystemRoot"`
	// MinVersion string `json:"minVersion"`
	// MaxVersion string `json:"maxVersion"`
	// CipherSuites            string           `json:"cipherSuites"`
	Fingerprint          string `json:"fingerprint"`
	RejectUnknownSNI     bool   `json:"reject_unknown_sni"`
	PinnedPeerCertSha256 string `json:"pinned_peer_cert_sha256"`
	// CurvePreferences        *StringList      `json:"curvePreferences"`
	// MasterKeyLog            string           `json:"masterKeyLog"`
	// ServerNameToVerify      string           `json:"serverNameToVerify"`
	// VerifyPeerCertInNames   []string         `json:"verifyPeerCertInNames"`
	// ECHServerKeys           string           `json:"echServerKeys"`
	// ECHConfigList           string           `json:"echConfigList"`
	// ECHForceQuery           string           `json:"echForceQuery"`
	// ECHSocketSettings       *SocketConfig    `json:"echSockopt"`
}

type REALITYConfig struct {
	// MasterKeyLog string          `json:"masterKeyLog"`
	// Show         bool            `json:"show"`
	// Target       json.RawMessage `json:"target"`
	// Dest         json.RawMessage `json:"dest"`
	// Type         string   `json:"type"`
	// Xver         uint64   `json:"xver"`
	// ServerNames  []string `json:"serverNames"`
	// PrivateKey   string   `json:"privateKey"`
	// MinClientVer string   `json:"minClientVer"`
	// MaxClientVer string   `json:"maxClientVer"`
	// MaxTimeDiff  uint64   `json:"maxTimeDiff"`
	// ShortIds     []string `json:"shortIds"`
	// Mldsa65Seed  string   `json:"mldsa65Seed"`

	// LimitFallbackUpload   LimitFallback `json:"limitFallbackUpload"`
	// LimitFallbackDownload LimitFallback `json:"limitFallbackDownload"`

	Fingerprint string `json:"fingerprint"`
	ServerName  string `json:"server_name"`
	// Password is the newer Xray name of PublicKey: newer panels write only this one.
	Password      string `json:"password"`
	PublicKey     string `json:"public_key"`
	ShortId       string `json:"short_id"`
	KeyShare      string `json:"key_share"` // Hiddify only, see getRealityKeyShare
	Mldsa65Verify string `json:"mldsa65_verify"`
	// SpiderX       string `json:"spiderX"`
}

// publicKey returns the server's public key: "password" when it is set, as in Xray, else "publicKey".
func (c *REALITYConfig) publicKey() string {
	if c.Password != "" {
		return c.Password
	}
	return c.PublicKey
}

// parseXHTTPExtra reads the extra of an XHTTP link, which tunes the transport (padding, sizes, a
// separate download server). One escaped twice is unescaped again; a field of the wrong type is left
// at its default, and so is an extra that is no JSON: v2rayN and v2rayNG keep such a link too.
func parseXHTTPExtra(extra string) XHTTPExtra {
	x, _ := readXHTTPExtra(extra)
	return x
}

// readXHTTPExtra is parseXHTTPExtra that also tells what could not be read.
func readXHTTPExtra(extra string) (x XHTTPExtra, err error) {
	snake, err := xrayExtraToSnake([]byte(extra))
	for range 2 {
		if err == nil {
			break
		}
		unescaped, unescapeErr := url.QueryUnescape(extra)
		if unescapeErr != nil {
			break
		}
		extra = unescaped
		snake, err = xrayExtraToSnake([]byte(extra))
	}
	if err != nil {
		return XHTTPExtra{}, err
	}
	var wrongType *json.UnmarshalTypeError
	if err = json.Unmarshal(snake, &x); err != nil && !errors.As(err, &wrongType) {
		return XHTTPExtra{}, err
	}
	return x, err
}

// mergeXHTTPSettings puts the xhttpSettings of a download leg, where Xray has all of its settings, over those
// that are next to them.
func (d *DownloadSettings) mergeXHTTPSettings() {
	if d.XHTTPSettings == nil {
		return
	}
	content, err := json.Marshal(compactJSON(jsonMap(d.XHTTPSettings)))
	if err == nil {
		_ = json.Unmarshal(content, &d.V2RayXHTTPBaseOptions)
	}
}

// jsonMap is value as decoded JSON.
func jsonMap(value any) map[string]any {
	var decoded map[string]any
	if content, err := json.Marshal(value); err == nil {
		_ = json.Unmarshal(content, &decoded)
	}
	return decoded
}

// compactJSON leaves the empty values out of decoded JSON: null, "" and objects with nothing in them.
func compactJSON(object map[string]any) map[string]any {
	for key, value := range object {
		if nested, isObject := value.(map[string]any); isObject {
			value = compactJSON(nested)
			if len(nested) == 0 {
				value = nil
			}
		}
		if value == nil || value == "" {
			delete(object, key)
		}
	}
	return object
}

// The other half: an XHTTP transport as the extra of a link.

// snakeAcronyms are the words that Xray writes in capitals.
var snakeAcronyms = map[string]string{"id": "ID", "http": "HTTP", "grpc": "GRPC", "sse": "SSE"}

// snakeToCamel is the other half of camelToSnake.
func snakeToCamel(key string) string {
	words := strings.Split(key, "_")
	for i, word := range words {
		if i == 0 || word == "" {
			continue
		}
		if acronym, ok := snakeAcronyms[word]; ok {
			words[i] = acronym
		} else {
			words[i] = strings.ToUpper(word[:1]) + word[1:]
		}
	}
	return strings.Join(words, "")
}

// xhttpExtraValue is the extra of a link for options, with the names of Xray, "" when all of them are at
// their defaults. The host, the path and the mode have parameters of their own.
func xhttpExtraValue(options option.V2RayXHTTPOptions) string {
	extra := xrayXHTTPSettings(options.V2RayXHTTPBaseOptions, options.Mode)
	delete(extra, "host")
	delete(extra, "path")
	if options.Download != nil {
		extra["downloadSettings"] = xrayDownloadSettings(options.Download, options.Mode)
	}
	if len(extra) == 0 {
		return ""
	}
	return jsonLine(extra)
}

// xrayXHTTPSettings are options with the names of Xray, without those at their defaults.
func xrayXHTTPSettings(options option.V2RayXHTTPBaseOptions, mode string) map[string]any {
	read := func(base option.V2RayXHTTPBaseOptions) map[string]any {
		// reading them gives the defaults
		whole := option.V2RayXHTTPOptions{Mode: mode, V2RayXHTTPBaseOptions: base}
		if content, err := json.Marshal(whole); err == nil {
			var filled option.V2RayXHTTPOptions
			if json.Unmarshal(content, &filled) == nil {
				base = filled.V2RayXHTTPBaseOptions
			}
		}
		return compactJSON(jsonMap(&base))
	}
	values, defaults := read(options), read(option.V2RayXHTTPBaseOptions{})
	settings := map[string]any{}
	for key, value := range values {
		if defaultValue, ok := defaults[key]; ok && jsonLine(value) == jsonLine(defaultValue) {
			continue
		}
		switch key {
		case "domain_strategy": // not used by the core
		case "headers":
			settings[key] = value
		case "session_placement": // Xray's names since 2026
			settings["sessionIDPlacement"] = value
		case "session_key":
			settings["sessionIDKey"] = value
		case "h2_params":
			if params, ok := value.(map[string]any); ok {
				for _, name := range []string{"send_ping_timeout", "ping_timeout", "write_byte_timeout"} {
					text, _ := params[name].(string)
					if duration, err := time.ParseDuration(text); err == nil {
						params[name] = duration.Nanoseconds() // see h2Durations
					}
				}
			}
			settings["h2Params"] = camelKeys(value)
		default:
			settings[snakeToCamel(key)] = camelKeys(value)
		}
	}
	return settings
}

func camelKeys(value any) any {
	object, isObject := value.(map[string]any)
	if !isObject {
		return value
	}
	out := make(map[string]any, len(object))
	for key, item := range object {
		out[snakeToCamel(key)] = camelKeys(item)
	}
	return out
}

// xrayDownloadSettings is a download leg as the downloadSettings of Xray.
func xrayDownloadSettings(download *option.V2RayXHTTPDownloadOptions, mode string) map[string]any {
	settings := map[string]any{"network": "xhttp"}
	if download.Server != "" {
		settings["address"] = download.Server
	}
	if download.ServerPort != 0 {
		settings["port"] = download.ServerPort
	}
	setXrayTLS(settings, download.TLS)
	if xhttp := xrayXHTTPSettings(download.V2RayXHTTPBaseOptions, mode); len(xhttp) > 0 {
		settings["xhttpSettings"] = xhttp
	}
	return settings
}
