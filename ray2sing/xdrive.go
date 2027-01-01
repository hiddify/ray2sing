package ray2sing

import (
	"encoding/json"

	Xbadoption "github.com/sagernet/sing-box/common/xray/json/badoption"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	sjson "github.com/sagernet/sing/common/json"
)

// xdriveLinkSettings is Xray's xdriveSettings, carried as JSON in the xdrive= parameter of a link
// with type=xdrive (Xray has no share link form for XDRIVE). address and port are Xray's
// streamSettings address and port: the fronting address of the storage requests.
type xdriveLinkSettings struct {
	Endpoint          string          `json:"endpoint,omitempty"`
	RemoteFolder      string          `json:"remoteFolder,omitempty"`
	Service           string          `json:"service,omitempty"`
	Secrets           []string        `json:"secrets,omitempty"`
	SegmentBytes      uint32          `json:"segmentBytes,omitempty"`
	FlushIntervalMs   uint32          `json:"flushIntervalMs,omitempty"`
	PollIntervalMs    uint32          `json:"pollIntervalMs,omitempty"`
	MaxPollIntervalMs uint32          `json:"maxPollIntervalMs,omitempty"`
	SessionTTLSeconds uint32          `json:"sessionTtlSeconds,omitempty"`
	Concurrency       uint32          `json:"concurrency,omitempty"`
	EagerWindowMs     uint32          `json:"eagerWindowMs,omitempty"`
	HoleTimeoutMs     uint32          `json:"holeTimeoutMs,omitempty"`
	Template          json.RawMessage `json:"template,omitempty"`
	S3                *struct {
		Region string `json:"region,omitempty"`
		Prefix string `json:"prefix,omitempty"`
		// of the versions before 26.12.31
		Endpoint  string `json:"endpoint,omitempty"`
		Bucket    string `json:"bucket,omitempty"`
		PathStyle *bool  `json:"pathStyle,omitempty"`
	} `json:"s3,omitempty"`
	DB *struct {
		Prefix          string `json:"prefix,omitempty"`
		AutoCreateTable *bool  `json:"autoCreateTable,omitempty"`
		DeleteBatchSize uint32 `json:"deleteBatchSize,omitempty"`
		PrefetchCount   uint32 `json:"prefetchCount,omitempty"`
		PrefetchBytes   uint32 `json:"prefetchBytes,omitempty"`
		DisablePrefetch bool   `json:"disablePrefetch,omitempty"`
		MaxOpenConns    uint32 `json:"maxOpenConns,omitempty"`
		MaxIdleConns    uint32 `json:"maxIdleConns,omitempty"`
	} `json:"db,omitempty"`
	Xmux *struct {
		MaxConcurrency   Xbadoption.Range `json:"maxConcurrency,omitempty"`
		MaxConnections   Xbadoption.Range `json:"maxConnections,omitempty"`
		CMaxReuseTimes   Xbadoption.Range `json:"cMaxReuseTimes,omitempty"`
		HMaxRequestTimes Xbadoption.Range `json:"hMaxRequestTimes,omitempty"`
		HMaxReusableSecs Xbadoption.Range `json:"hMaxReusableSecs,omitempty"`
		HKeepAlivePeriod int64            `json:"hKeepAlivePeriod,omitempty"`
	} `json:"xmux,omitempty"`
	Address string `json:"address,omitempty"`
	Port    uint16 `json:"port,omitempty"`
}

func getXDriveTransport(decoded map[string]string) (*option.V2RayTransportOptions, error) {
	content := decoded["xdrive"]
	if content == "" {
		return nil, E.New("xdrive: missing the xdrive parameter")
	}
	var settings xdriveLinkSettings
	if err := json.Unmarshal([]byte(content), &settings); err != nil {
		return nil, E.Cause(err, "xdrive: parse the xdrive parameter")
	}
	if settings.Service == "local" { // keeps its data in a folder, on this device's own disk: no way to a server
		return nil, E.New("xdrive: the service local is refused, a link writes no files on this device")
	}
	options := option.V2RayXDriveOptions{
		Service:           settings.Service,
		Endpoint:          settings.Endpoint,
		RemoteFolder:      settings.RemoteFolder,
		Secrets:           settings.Secrets,
		SegmentBytes:      settings.SegmentBytes,
		FlushIntervalMs:   settings.FlushIntervalMs,
		PollIntervalMs:    settings.PollIntervalMs,
		MaxPollIntervalMs: settings.MaxPollIntervalMs,
		SessionTTLSeconds: settings.SessionTTLSeconds,
		Concurrency:       settings.Concurrency,
		EagerWindowMs:     settings.EagerWindowMs,
		HoleTimeoutMs:     settings.HoleTimeoutMs,
		Template:          sjson.RawMessage(settings.Template),
		FrontingAddress:   settings.Address,
		FrontingPort:      settings.Port,
	}
	if settings.S3 != nil {
		options.S3 = &option.V2RayXDriveS3Options{
			Endpoint:  settings.S3.Endpoint,
			Region:    settings.S3.Region,
			Prefix:    settings.S3.Prefix,
			Bucket:    settings.S3.Bucket,
			PathStyle: settings.S3.PathStyle,
		}
	}
	if db := settings.DB; db != nil {
		options.DB = &option.V2RayXDriveDBOptions{
			Prefix:          db.Prefix,
			AutoCreateTable: db.AutoCreateTable,
			DeleteBatchSize: db.DeleteBatchSize,
			PrefetchCount:   db.PrefetchCount,
			PrefetchBytes:   db.PrefetchBytes,
			DisablePrefetch: db.DisablePrefetch,
			MaxOpenConns:    db.MaxOpenConns,
			MaxIdleConns:    db.MaxIdleConns,
		}
	}
	if settings.Xmux != nil {
		options.Xmux = &option.V2RayXHTTPXmuxOptions{
			MaxConcurrency:   settings.Xmux.MaxConcurrency,
			MaxConnections:   settings.Xmux.MaxConnections,
			CMaxReuseTimes:   settings.Xmux.CMaxReuseTimes,
			HMaxRequestTimes: settings.Xmux.HMaxRequestTimes,
			HMaxReusableSecs: settings.Xmux.HMaxReusableSecs,
			HKeepAlivePeriod: settings.Xmux.HKeepAlivePeriod,
		}
	}
	return &option.V2RayTransportOptions{Type: C.V2RayTransportTypeXDrive, XDriveOptions: options}, nil
}

// xdriveLinkValue is the other half of getXDriveTransport.
func xdriveLinkValue(options option.V2RayXDriveOptions) map[string]any {
	settings := xdriveLinkSettings{
		Endpoint:          options.Endpoint,
		RemoteFolder:      options.RemoteFolder,
		Service:           options.Service,
		Secrets:           options.Secrets,
		SegmentBytes:      options.SegmentBytes,
		FlushIntervalMs:   options.FlushIntervalMs,
		PollIntervalMs:    options.PollIntervalMs,
		MaxPollIntervalMs: options.MaxPollIntervalMs,
		SessionTTLSeconds: options.SessionTTLSeconds,
		Concurrency:       options.Concurrency,
		EagerWindowMs:     options.EagerWindowMs,
		HoleTimeoutMs:     options.HoleTimeoutMs,
		Template:          json.RawMessage(options.Template),
		Address:           options.FrontingAddress,
		Port:              options.FrontingPort,
	}
	value := compactJSON(jsonMap(&settings))
	// the same fields in the same words, in snake_case here and in camelCase in Xray
	if options.S3 != nil {
		value["s3"] = camelKeys(jsonMap(options.S3))
	}
	if options.DB != nil {
		value["db"] = camelKeys(jsonMap(options.DB))
	}
	if options.Xmux != nil {
		value["xmux"] = camelKeys(compactJSON(jsonMap(options.Xmux)))
	}
	return value
}
