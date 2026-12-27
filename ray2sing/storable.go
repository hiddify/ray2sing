package ray2sing

import (
	"context"
	"errors"
	"sync"

	"github.com/sagernet/sing-box/include"
	T "github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

var storedContext = sync.OnceValue(func() context.Context { return include.Context(context.Background()) })

// checkStorable reports a link whose outbound can not be written as JSON and read back, such as a
// hysteria2 link with an obfs the engine does not know. A profile is stored as one JSON document, so a
// single such outbound made the whole subscription fail (hiddify-core#284).
func checkStorable(outend *OutEnd) error {
	var link T.Options
	if outend.outbound != nil {
		link.Outbounds = []T.Outbound{*outend.outbound}
	}
	if outend.endpoint != nil {
		link.Endpoints = []T.Endpoint{*outend.endpoint}
	}
	content, err := json.MarshalContext(storedContext(), &link)
	if err == nil {
		err = json.UnmarshalContext(storedContext(), content, new(T.Options))
	}
	// the reason alone, without the Go types and the JSON path around it
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		err = cause
	}
	return err
}
