package client

import (
	"context"
	"errors"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// A device added without a confirmation waits 24 hours before it becomes
// active (PROTOCOL.md, section 6.5); a confirmation on another device of
// the person makes it active at once. Until then the person may write on
// it: Send keeps such letters on the device, and SendWaiting or
// RunWaiting send them by themselves once the device is active. If the
// owner revokes the device meanwhile, they never leave.

// WaitingError means the letter was written on a device that is not active
// yet. Send kept it in Client.Waiting; the app shows "Letters from this
// device start to leave at …" with ActiveFrom, the device's active_from by
// the post office's record, unless another device confirms it sooner.
// Err is set when the device could not read its own record to learn of
// such a confirmation: it tries again by itself (RunWaiting).
type WaitingError struct {
	ActiveFrom time.Time
	Err        error
}

func (e *WaitingError) Error() string {
	s := "dearpost: this device is not active yet; its letters leave from " + e.ActiveFrom.UTC().Format(time.RFC3339)
	if e.Err != nil {
		s += " (its record could not be read: " + e.Err.Error() + ")"
	}
	return s
}

func (e *WaitingError) Unwrap() error { return e.Err }

// WaitingLetter is a letter written on a device that is not active yet,
// with what Send needs to send it later. Its Written stays the time the
// person wrote it.
type WaitingLetter struct {
	Letter           dearpost.Letter           `cbor:"letter"`
	ExpectedIdentity *dearpost.HybridPublicKey `cbor:"expected_identity,omitempty"`
	Acceptances      []dearpost.Acceptance     `cbor:"acceptances,omitempty"`
}

// WaitingResult is what became of a letter that SendWaiting sent: its
// envelope and error are those Send would have returned for it, and the
// app treats them alike (the hidden copy in transit, Returned, a changed
// key).
type WaitingResult struct {
	Letter   dearpost.Letter
	Envelope dearpost.Envelope
	Err      error
}

const (
	// waitingPoll is how often RunWaiting looks at the device's own record
	// while it waits, to find a confirmation by another device sooner
	// than at active_from. The letter of type device-setup that the
	// confirming device sends (section 6.5) wakes it at once.
	waitingPoll = 15 * time.Minute
	// waitingRetry is the least RunWaiting waits after the post office
	// refused the device again: a device clock ahead of the office's.
	waitingRetry = 30 * time.Second
)

// sendOrWait sends a letter, or keeps it in Waiting if the device is not
// active yet. It never seals a letter with a certificate that is not
// active by the post office's clock: the recipient would discard it, while
// the office, if another device confirmed this one, would take it
// (section 6.5).
func (c *Client) sendOrWait(ctx context.Context, letter dearpost.Letter, opt SendOptions) (dearpost.Envelope, error) {
	if err := c.refreshCert(ctx); err != nil || !c.certActive() {
		active := time.Unix(int64(c.Device.Certificate().ActiveFrom), 0)
		c.keepWaiting(WaitingLetter{Letter: letter, ExpectedIdentity: opt.ExpectedIdentity, Acceptances: opt.Acceptances}, active)
		return dearpost.Envelope{}, &WaitingError{ActiveFrom: active, Err: err}
	}
	env, err := c.sendLetter(ctx, letter, opt)
	var ae *APIError
	if errors.As(err, &ae) && ae.Code == dearpost.ErrCodeDeviceWaiting {
		c.keepWaiting(WaitingLetter{Letter: letter, ExpectedIdentity: opt.ExpectedIdentity, Acceptances: opt.Acceptances}, ae.ActiveFrom)
		return dearpost.Envelope{}, &WaitingError{ActiveFrom: ae.ActiveFrom}
	}
	return env, err
}

// keepWaiting adds a letter to Waiting until the device is active.
func (c *Client) keepWaiting(w WaitingLetter, until time.Time) {
	c.waitMu.Lock()
	c.Waiting = append(c.Waiting, w)
	c.WaitingUntil = until
	c.waitMu.Unlock()
}

// certActive tells whether the certificate the device holds is active by
// the post office's clock, with the 5 minutes it allows for the device's
// (section 9.2): only then may a letter be sealed with it.
func (c *Client) certActive() bool {
	return c.Device.Certificate().ActiveFrom <= uint64(c.officeNow().Add(dearpost.MaxClockSkew).Unix())
}

// errNotListed means that the device's own record no longer lists it as
// one of its devices: it was revoked.
var errNotListed = errors.New("client: this device is not an active device of its own record")

// refreshCert takes the device's certificate from its own record while
// the one it holds is not active yet by the post office's clock: another
// device may have confirmed it, which makes it active at once. A letter
// must carry the certificate the post office holds, as the recipient
// checks that the device was active when the letter arrived (section 7.3).
// It returns an error if the record could not be read or no longer lists
// the device: then the certificate held stays, and no letter may be
// sealed with it before it is active.
func (c *Client) refreshCert(ctx context.Context) error {
	if c.certActive() {
		return nil
	}
	rec, err := c.Lookup(ctx, c.Device.Address)
	if err != nil {
		return err
	}
	cert, ok := rec.Device(c.Device.ID)
	if !ok || rec.IsRevoked(c.Device.ID) {
		return errNotListed
	}
	if cert.ActiveFrom != c.Device.Certificate().ActiveFrom {
		return c.Device.AdoptCert(cert)
	}
	return nil
}

// officeNow is the post office's time by the device's clock and the time
// of the office's last answer: the device's own until one came.
func (c *Client) officeNow() time.Time {
	d, _ := c.clockSkew()
	return c.Now().Add(-d)
}

// SendWaiting sends the letters in Waiting, oldest first, once the device
// is active. It stops at the first letter the post office refuses because
// the device is still not active, and keeps that one and those after it.
// Every letter it hands over leaves Waiting, whatever became of it: its
// result is the one Send would have given. While the certificate the
// device holds is not active and its own record cannot be read, it sends
// nothing and returns the error of the lookup; the letters stay.
func (c *Client) SendWaiting(ctx context.Context) ([]WaitingResult, error) {
	c.waitSend.Lock()
	defer c.waitSend.Unlock()
	c.waitMu.Lock()
	queued := append([]WaitingLetter(nil), c.Waiting...)
	c.waitMu.Unlock()
	if len(queued) == 0 {
		return nil, nil
	}
	if err := c.refreshCert(ctx); err != nil || !c.certActive() {
		c.waitMu.Lock()
		c.WaitingUntil = time.Unix(int64(c.Device.Certificate().ActiveFrom), 0)
		c.waitMu.Unlock()
		return nil, err
	}
	var out []WaitingResult
	sent := 0
	for _, w := range queued {
		if ctx.Err() != nil {
			break // the rest stays for the next run
		}
		// A letter once tried is handed over with its result, even if ctx
		// ended meanwhile: its envelope may have reached the office, and
		// is sent again as it is, like any envelope in transit.
		env, err := c.sendLetter(ctx, w.Letter, SendOptions{ExpectedIdentity: w.ExpectedIdentity, Acceptances: w.Acceptances})
		var ae *APIError
		if errors.As(err, &ae) && ae.Code == dearpost.ErrCodeDeviceWaiting {
			c.waitMu.Lock()
			c.WaitingUntil = ae.ActiveFrom
			c.waitMu.Unlock()
			break
		}
		out = append(out, WaitingResult{Letter: w.Letter, Envelope: env, Err: err})
		sent++
	}
	c.waitMu.Lock()
	// Send appends to Waiting meanwhile, never takes from it.
	c.Waiting = append([]WaitingLetter(nil), c.Waiting[sent:]...)
	if len(c.Waiting) == 0 {
		c.WaitingUntil = time.Time{}
	}
	c.waitMu.Unlock()
	return out, ctx.Err()
}

// RunWaiting sends the letters in Waiting by itself: at the device's
// active_from, at once when wake receives (the app passes a signal when an
// item arrives, such as the letter of type device-setup that a device
// confirming this one sends), and every waitingPoll meanwhile, to notice a
// confirmation; a lookup of its own record that fails is tried again at
// the next of these. It returns the results once Waiting is empty, or with
// the error of ctx when it ends first.
func (c *Client) RunWaiting(ctx context.Context, wake <-chan struct{}) ([]WaitingResult, error) {
	var out []WaitingResult
	for {
		c.waitMu.Lock()
		left, until := len(c.Waiting), c.WaitingUntil
		c.waitMu.Unlock()
		if left == 0 {
			return out, nil
		}
		wait := time.Duration(0)
		if !until.IsZero() {
			// The device's own clock, set by the office's.
			wait = min(until.Sub(c.officeNow()), waitingPoll)
		}
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-wake:
				t.Stop()
			case <-ctx.Done():
				t.Stop()
				return out, ctx.Err()
			}
		}
		res, err := c.SendWaiting(ctx)
		out = append(out, res...)
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if err != nil {
			continue // the own record could not be read: at the next poll
		}
		c.waitMu.Lock()
		refused := len(c.Waiting) > 0 && !c.WaitingUntil.After(c.officeNow())
		c.waitMu.Unlock()
		if refused {
			// The office still refused what the clocks say may go.
			t := time.NewTimer(waitingRetry)
			select {
			case <-t.C:
			case <-wake:
				t.Stop()
			case <-ctx.Done():
				t.Stop()
				return out, ctx.Err()
			}
		}
	}
}
