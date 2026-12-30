package client

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// PushGateways returns the push gateways the device's post office signals
// through. The descriptors come through the post office, so the caller
// checks them against the key it pins (RegisterPush does).
func (c *Client) PushGateways(ctx context.Context) ([]dearpost.PushGatewayDescriptor, error) {
	var out dearpost.PushGateways
	err := c.do(ctx, http.MethodGet, "/v0/push/gateways", nil, &out, true)
	return out.Gateways, err
}

// ErrNoPinnedGateway means the post office does not signal through the push
// gateway of this app.
var ErrNoPinnedGateway = errors.New("dearpost: the post office does not use this app's push gateway")

// RegisterPush seals the platform push token to the gateway whose key the
// app pins and registers it through the post office (section 9.7). It
// returns when the registration expires. The device registers again when
// the platform token changes and at least once a week while the app runs.
func (c *Client) RegisterPush(ctx context.Context, pinned dearpost.HybridPublicKey, tok dearpost.PushToken) (time.Time, error) {
	gws, err := c.PushGateways(ctx)
	if err != nil {
		return time.Time{}, err
	}
	now := c.officeNow()
	_, domain := dearpost.SplitAddress(c.Device.Address)
	for _, gw := range gws {
		if gw.VerifyPinned(pinned, now) != nil {
			continue
		}
		tok.Time = uint64(now.Unix())
		sealed, err := dearpost.SealPushToken(gw, domain, tok)
		if err != nil {
			return time.Time{}, err
		}
		var out dearpost.PushRegistered
		if err := c.do(ctx, http.MethodPost, "/v0/push", dearpost.PushRegistration{Gateway: gw.URL, Sealed: sealed}, &out, true); err != nil {
			return time.Time{}, err
		}
		return time.Unix(int64(out.Expires), 0), nil
	}
	return time.Time{}, ErrNoPinnedGateway
}

// RemovePush stops push signals to this device.
func (c *Client) RemovePush(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v0/push/remove", nil, nil, true)
}
