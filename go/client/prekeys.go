package client

import (
	"context"
	"errors"
	"net/http"

	"github.com/fxamacker/cbor/v2"

	"github.com/DearPost/protocol/go/dearpost"
)

// The upkeep of the device's prekey stock (PROTOCOL.md, sections 6.3 and
// 9.10). Prekey requests of one device go one at a time: the caller does not
// run these methods concurrently for the same device.

// ErrStockMismatch means a status from the post office does not fit what
// the device knows about its stock. The device replaces its stock at the
// next upkeep.
var ErrStockMismatch = errors.New("dearpost: the post office's prekey status does not fit the device's stock")

// refused reports whether err is an answer after which the device does not
// send the same bytes again: a 4xx of the post office other than 401 (the
// clock may be wrong), 408 (a lost answer, section 9.2) and 429. The post
// office stored nothing. An answer without a code of the protocol comes
// from something in front of it and says nothing.
func refused(err error) bool {
	return registrationRefused(err) && !IsCode(err, dearpost.ErrCodeUnauthorized)
}

// settleUpload records the outcome of an upload. An upload is not sent
// again as it is, so a refusal, 401 and 429 included, means its prekeys
// were never stored; without an answer they may or may not be, and the
// device has lost track.
func (c *Client) settleUpload(keys []dearpost.Prekey, st dearpost.PrekeysStatus, err error) {
	now := c.officeNow()
	switch {
	case err == nil:
		c.Device.PrekeysAccepted(keys, st, now)
	case registrationRefused(err) || IsCode(err, dearpost.ErrCodeRateLimited):
		c.Device.PrekeysRefused(keys, IsCode(err, dearpost.ErrCodeConflict), now)
	default:
		c.Device.PrekeysUnanswered(keys)
	}
}

// PrekeyStatus asks the post office how many one-time prekeys it holds (an
// upload with no prekeys) and applies what the answer tells.
func (c *Client) PrekeyStatus(ctx context.Context) (dearpost.PrekeysStatus, error) {
	var st dearpost.PrekeysStatus
	if err := c.do(ctx, http.MethodPost, dearpost.PathPrekeys, dearpost.PrekeysUpload{}, &st, true); err != nil {
		return st, err
	}
	if !c.Device.Reconcile(st, c.officeNow()) {
		return st, ErrStockMismatch
	}
	return st, nil
}

// ReplacePrekeys replaces the device's whole one-time stock with n new
// one-time prekeys and a new last-resort prekey (section 9.10). If an
// earlier replace still waits for its answer, it sends exactly those bytes
// again instead. After a 409 it numbers the prekeys from the post office's
// next_prekey_id on and tries once more.
func (c *Client) ReplacePrekeys(ctx context.Context, n int) (dearpost.PrekeysStatus, error) {
	for attempt := 0; ; attempt++ {
		body := c.Device.PendingReplace()
		if body == nil {
			var err error
			if body, err = c.Device.MakeReplace(n, c.officeNow()); err != nil {
				return dearpost.PrekeysStatus{}, err
			}
		}
		var st dearpost.PrekeysStatus
		err := c.do(ctx, http.MethodPost, dearpost.PathPrekeysReplace, cbor.RawMessage(body), &st, true)
		switch {
		case err == nil:
			if !c.Device.ReplaceAccepted(st, c.officeNow()) {
				return st, ErrStockMismatch
			}
			return st, nil
		case IsCode(err, dearpost.ErrCodeConflict) && attempt == 0:
			// The post office accepted higher ids than this device knows
			// of, as after a restore from a backup.
			c.Device.ReplaceRefused(c.officeNow())
			var cur dearpost.PrekeysStatus
			if err := c.do(ctx, http.MethodPost, dearpost.PathPrekeys, dearpost.PrekeysUpload{}, &cur, true); err != nil {
				return cur, err
			}
			c.Device.SkipPrekeyIDs(cur.NextPrekeyID)
		case refused(err):
			c.Device.ReplaceRefused(c.officeNow())
			return st, err
		default:
			// No answer, 401, 429 or 5xx: the same bytes go again next time.
			return st, err
		}
	}
}

// MaintainPrekeys is the reference upkeep of the stock, run at least every
// UpkeepEvery while the post office can be reached. A replace without an
// answer goes again first, with no other prekey request in between (section
// 9.10); otherwise it asks for the status. From the answer on the post
// office's time is known, and the stock goes by it, so a device clock far
// off deletes no private part early.
// Then it deletes private parts whose time is up, replaces the whole stock
// with target prekeys when the device lost track or the stock is due for
// rotation, and otherwise tops it up to target when fewer than low are left.
// The device of a person uses dearpost.OneTimeStock and LowOneTimeStock.
func (c *Client) MaintainPrekeys(ctx context.Context, target, low int) error {
	var st dearpost.PrekeysStatus
	var err error
	if c.Device.PendingReplace() != nil {
		if st, err = c.ReplacePrekeys(ctx, target); err != nil {
			return err
		}
	} else if st, err = c.PrekeyStatus(ctx); err != nil && !errors.Is(err, ErrStockMismatch) {
		return err
	}
	c.Device.PrunePrekeys(c.officeNow())
	if err == nil && !c.Device.NeedsReplace(c.officeNow()) && st.OneTimeLeft < low {
		if n := min(target, dearpost.MaxOneTimeStock) - st.OneTimeLeft; n > 0 {
			if _, err := c.UploadPrekeys(ctx, n, false); err != nil && !c.Device.NeedsReplace(c.officeNow()) {
				return err
			}
		}
	}
	if !c.Device.NeedsReplace(c.officeNow()) {
		return nil
	}
	_, err = c.ReplacePrekeys(ctx, target)
	return err
}
