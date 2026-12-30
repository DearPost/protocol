package client

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// A letter the post office has not accepted waits on the device without a
// time limit and leaves when it can, also a month later (PROTOCOL.md,
// section 8.4). It comes back without having been accepted only on an
// answer that settles it, or after seven counted days on which the reason
// lay with the recipient. Transit is what a client keeps of such a letter,
// and Deliver one try of it.

const (
	// countedDays is how many counted days send a letter back.
	countedDays = 7
	// dayApart is the least time between two counted tries.
	dayApart = 24 * time.Hour
	// lostAgain is how long a letter whose envelope was lost goes again by
	// itself, from the first acceptance.
	lostAgain = 7 * 24 * time.Hour
)

// Transit is the hidden copy of a letter on the device that sends it, from
// Send until the letter is settled. It encodes to CBOR as it is; an app
// writes it to its storage whenever Deliver asks for it.
type Transit struct {
	// Letter is the letter as the person wrote it, with its Written. A
	// move of the recipient changes To.
	Letter dearpost.Letter `cbor:"letter"`
	// Identity is the only key the letter may be sealed for: that of the
	// contact, the invitation or the QR code, or the one it was first
	// sealed for.
	Identity    *dearpost.HybridPublicKey `cbor:"identity,omitempty"`
	Acceptances []dearpost.Acceptance     `cbor:"acceptances,omitempty"`
	// Envelope is the envelope on its way, nil if none is sealed.
	Envelope *dearpost.Envelope `cbor:"envelope,omitempty"`
	// Claimed is when the prekeys of Envelope were claimed, by the
	// device's clock, in Unix time.
	Claimed uint64 `cbor:"claimed,omitempty"`
	// Unsettled: a try of Envelope got no answer that says it was not
	// accepted, so it may have arrived.
	Unsettled bool `cbor:"unsettled,omitempty"`
	// Behind are the envelopes left behind that may have arrived, the
	// newest last, at most dearpost.MaxEarlier.
	Behind [][]byte `cbor:"behind,omitempty"`
	// Accepted is when the post office accepted Envelope, 0 if it did not;
	// FirstAccepted when it first accepted any envelope of the letter.
	Accepted      uint64 `cbor:"accepted,omitempty"`
	FirstAccepted uint64 `cbor:"first_accepted,omitempty"`
	// Days counts the days on which the letter could not leave because of
	// the recipient, LastCounted is when the last one was counted.
	Days        int    `cbor:"days,omitempty"`
	LastCounted uint64 `cbor:"last_counted,omitempty"`
}

// Fate is what Deliver says about a letter.
type Fate int

const (
	// Waits: the letter stays in transit and goes again later, after the
	// RetryAfter of the error if it has one.
	Waits Fate = iota
	// Accepted: the post office accepted the letter. The app keeps the
	// copy for 16 days and a full read of the inbox (section 8.4).
	Accepted
	// Returned: the letter goes to Returned, for the reason in the error.
	Returned
)

// ErrReadInboxFirst means an envelope of the letter may have arrived, and
// Deliver would seal the letter anew: the device first reads its inbox to
// the end, since a return of that envelope settles the letter.
var ErrReadInboxFirst = errors.New("client: read the inbox to the end before the letter is sealed anew")

// noAnswerError is a request that got no answer, or not all of it.
type noAnswerError struct{ err error }

func (e *noAnswerError) Error() string { return e.err.Error() }
func (e *noAnswerError) Unwrap() error { return e.err }

// tooOld reports whether Envelope must be left behind: its prekeys were
// claimed dearpost.ResealAfter ago. A claim in the future means the
// device's clock was set back, and the age is unknown.
func (t *Transit) tooOld(now time.Time) bool {
	claimed := time.Unix(int64(t.Claimed), 0)
	return now.Sub(claimed) >= dearpost.ResealAfter || claimed.Sub(now) > dearpost.MaxClockSkew
}

// leaveBehind forgets Envelope, and remembers its id if it may have
// arrived.
func (t *Transit) leaveBehind() {
	if t.Envelope != nil && t.Unsettled {
		t.Behind = append(t.Behind, t.Envelope.EnvelopeID)
		if n := len(t.Behind) - dearpost.MaxEarlier; n > 0 {
			t.Behind = t.Behind[n:]
		}
	}
	t.Envelope, t.Claimed, t.Unsettled, t.Accepted = nil, 0, false, 0
}

// ToKey lets the letter go to another identity key, as the person decided
// after a KeyChangedError. The counted days start again.
func (t *Transit) ToKey(key dearpost.HybridPublicKey) {
	t.leaveBehind()
	t.Identity = &key
	t.Days, t.LastCounted = 0, 0
}

// Deliver tries to hand a letter to the post office once. It seals the
// letter if no envelope is on its way, or anew if the one that is can no
// longer be sent; inboxRead says that the device has read its inbox to the
// end since it started and passed every return to Return. save writes t to
// the app's storage: Deliver calls it before each envelope leaves and after
// each change, and tries nothing if it fails.
//
// With Waits the error says why; it is nil only with Accepted.
func (c *Client) Deliver(ctx context.Context, t *Transit, inboxRead bool, save func() error) (Fate, error) {
	if t.Accepted != 0 {
		return Accepted, nil
	}
	if t.Envelope != nil && t.tooOld(c.Now()) {
		if t.Unsettled && !inboxRead {
			return Waits, ErrReadInboxFirst
		}
		t.leaveBehind()
	}
	if t.Envelope == nil && len(t.Behind) > 0 && !inboxRead {
		return Waits, ErrReadInboxFirst
	}
	if err := c.refreshCert(ctx); err != nil {
		return Waits, err
	}
	if !c.certActive() {
		return Waits, &WaitingError{ActiveFrom: time.Unix(int64(c.Device.Certificate().ActiveFrom), 0)}
	}
	to := t.Letter.To
	err := c.try(ctx, t, save)
	now := c.Now()
	if t.Letter.To != to {
		t.Days, t.LastCounted = 0, 0 // a new way
	}
	switch {
	case err == nil:
		t.Accepted, t.Unsettled = uint64(now.Unix()), false
		if t.FirstAccepted == 0 {
			t.FirstAccepted = t.Accepted
		}
		return Accepted, save()
	case settles(err):
		return Returned, err
	case t.FirstAccepted != 0:
		// A lost letter goes again for 7 days, whatever keeps it.
		if now.Sub(time.Unix(int64(t.FirstAccepted), 0)) >= lostAgain {
			return Returned, err
		}
	case c.countsDay(err):
		last := time.Unix(int64(t.LastCounted), 0)
		if since := now.Sub(last); since >= dayApart || since < 0 {
			t.Days++
			t.LastCounted = uint64(now.Unix())
		}
		if t.Days >= countedDays {
			return Returned, err
		}
	}
	if serr := save(); serr != nil {
		return Waits, errors.Join(err, serr)
	}
	return Waits, err
}

// Return takes a return notice (section 8.4). ours is false if the notice
// is not about this letter, or says nothing about it any more. Otherwise
// the letter goes to Returned, or, if its envelope was lost, waits to be
// sealed anew by the next Deliver.
func (t *Transit) Return(n dearpost.ReturnNotice, now time.Time) (fate Fate, ours bool) {
	id := string(n.EnvelopeID)
	current := t.Envelope != nil && string(t.Envelope.EnvelopeID) == id
	behind := false
	for _, b := range t.Behind {
		behind = behind || string(b) == id
	}
	if !current && !behind || !current && t.Envelope != nil {
		// Another envelope of the letter is on its way: what became of one
		// left behind does not matter.
		return Waits, false
	}
	if t.FirstAccepted == 0 {
		t.FirstAccepted = uint64(now.Unix())
	}
	if n.Reason != dearpost.ReturnLost {
		return Returned, true
	}
	if current {
		// A device may have opened it before it was lost.
		t.Unsettled = true
		t.leaveBehind()
	}
	if now.Sub(time.Unix(int64(t.FirstAccepted), 0)) >= lostAgain {
		return Returned, true
	}
	return Waits, true
}

// try hands Envelope to the post office, sealing the letter first if there
// is none. If the recipient's devices or address changed since the record
// was fetched, the letter is sealed anew at once, only for the identity it
// was meant for, and handed over once more. t holds the last envelope
// sealed, and save is called before each one leaves.
func (c *Client) try(ctx context.Context, t *Transit, save func() error) error {
	if t.Envelope == nil {
		if err := c.sealTransit(ctx, t); err != nil {
			return err
		}
	}
	err := c.postTransit(ctx, t, save)
	if !IsCode(err, dearpost.ErrCodeStaleRecord) && !hasMoved(err) {
		return err
	}
	if serr := c.sealTransit(ctx, t); serr != nil {
		return serr
	}
	err = c.postTransit(ctx, t, save)
	var ae *APIError
	if errors.As(err, &ae) && ae.Code == dearpost.ErrCodeStaleRecord && ae.RetryAfter == 0 {
		ae.RetryAfter = staleRetry
	}
	return err
}

// postTransit posts Envelope. Until an answer settles it, it may have
// arrived: t says so before the envelope leaves.
func (c *Client) postTransit(ctx context.Context, t *Transit, save func() error) error {
	before := t.Unsettled
	t.Unsettled = true
	if err := save(); err != nil {
		t.Unsettled = before
		return &saveError{err}
	}
	err := c.Post(ctx, *t.Envelope, t.Acceptances...)
	if err == nil || notAccepted(err) {
		t.Unsettled = before
	}
	if IsCode(err, dearpost.ErrCodeNoSuchAddress) {
		// This answer carries no proof (section 9.2), so it settles nothing.
		// A lookup does, with one, or says where the person went.
		if _, err = c.Lookup(ctx, t.Letter.To, t.Acceptances...); err == nil {
			err = errors.New("client: the post office refused a letter to an address it has")
		}
	}
	return err
}

// sealTransit seals the letter for the recipient as they are now, and
// leaves the envelope before, if any, behind. If it fails, that envelope
// stays.
func (c *Client) sealTransit(ctx context.Context, t *Transit) error {
	next := *t
	next.leaveBehind()
	letter := t.Letter
	letter.Earlier = nil
	if letter.Type == dearpost.LetterTypeLetter && len(next.Behind) > 0 {
		letter.Earlier = next.Behind
	}
	claimed := c.Now()
	env, identity, err := c.seal(ctx, letter, t.Identity, t.Acceptances)
	if to := letter.To; IsCode(err, dearpost.ErrCodeNoSuchAddress) && dearpost.IsServiceName(to) {
		service, ok, serr := c.ServiceAddress(ctx, to, err)
		if serr != nil {
			return serr
		}
		if ok {
			letter.To, letter.WrittenTo = service, to
			claimed = c.Now()
			env, identity, err = c.seal(ctx, letter, t.Identity, t.Acceptances)
		}
	}
	if hasMoved(err) {
		claimed = c.Now()
		env, identity, err = c.sealMoved(ctx, &letter, t.Identity, t.Acceptances, err)
	}
	if err != nil {
		return err
	}
	letter.Earlier = nil
	next.Letter, next.Envelope, next.Claimed, next.Identity = letter, &env, uint64(claimed.Unix()), &identity
	*t = next
	return nil
}

// saveError is a failure of the app's own storage.
type saveError struct{ err error }

func (e *saveError) Error() string { return "client: could not be stored: " + e.err.Error() }
func (e *saveError) Unwrap() error { return e.err }

// notAccepted reports whether err is an answer that says an envelope was not
// accepted: any 4xx or 503 of the protocol but 408 and office-down.
// Everything else (no answer, office-down, another 5xx, an answer that is
// not of the protocol) leaves open whether it was.
func notAccepted(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Code != "" && ae.Code != dearpost.ErrCodeOfficeDown &&
		(ae.Status/100 == 4 && ae.Status != http.StatusRequestTimeout || ae.Status == http.StatusServiceUnavailable)
}

// settles reports whether err ends the letter's way at once: there is
// nothing to try again. The app says why, and for no-such-address and
// no-post-office offers ordinary email under the rules of section 5.2.
func settles(err error) bool {
	if errors.Is(err, dearpost.ErrEnvelopeTooLarge) {
		return true
	}
	var ae *APIError
	if !errors.As(err, &ae) {
		return false
	}
	switch ae.Code {
	case dearpost.ErrCodeNoSuchAddress, dearpost.ErrCodeNoPostOffice, dearpost.ErrCodeAddressClosed, dearpost.ErrCodeTooLarge:
		// The first comes only from a claim or a lookup, which prove it, and
		// the second is ErrKTDown for a domain known to have an office.
		return true
	}
	return false
}

// countsDay reports whether a try that failed with err counts toward the
// days after which the letter comes back (section 8.4): the device's own
// post office answered, and the reason lies with the recipient. What the
// device, its clock, its connection, its own post office or a limit of the
// sender causes never counts: such a letter waits.
//
// An app that knows that the domain of its own address is not served now
// does not count forbidden either; this client does not follow that.
func (c *Client) countsDay(err error) bool {
	var none *noAnswerError
	var store *saveError
	switch {
	case c.clockWrong(), errors.Is(err, ErrClockSkew), errors.As(err, &none), errors.As(err, &store),
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return false
	}
	var ae *APIError
	if !errors.As(err, &ae) {
		// The office answered, and the answer does not hold: a record, a
		// proof or a prekey that does not verify, no prekey for any
		// device, or a key the letter must not follow.
		return true
	}
	switch ae.Code {
	case "":
		return false // not an answer of the protocol, whatever its status
	case dearpost.ErrCodeOfficeDown:
		return ae.Status == http.StatusBadGateway // the other post office, not this one
	case dearpost.ErrCodeNoPrekeys:
		return true
	case dearpost.ErrCodeCacheFull, dearpost.ErrCodeRateLimited, dearpost.ErrCodeFirstLetterLimit, dearpost.ErrCodeBusy,
		dearpost.ErrCodeUnauthorized, dearpost.ErrCodeDeviceWaiting, dearpost.ErrCodeSlowUpload:
		return false
	}
	return ae.Status/100 == 4
}
