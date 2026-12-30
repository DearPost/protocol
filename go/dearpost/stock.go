package dearpost

import (
	"errors"
	"slices"
	"time"
)

// The device side of the prekey stock (PROTOCOL.md, section 6.3): what the
// device knows about the prekeys at its post office, what it infers from a
// prekeys-status, and when it deletes private parts.
//
// The caller sends prekey requests one at a time and reports every outcome:
// an answer with a status, a refusal (any 4xx after which it does not send
// the same bytes again) or no answer at all.

type stockState int

const (
	stockMade   stockState = iota // made, its request not answered yet
	stockHeld                     // accepted, and the post office may still hand it out
	stockUnsure                   // its request got no answer: it may or may not be stored
	stockGone                     // the post office no longer hands it out
)

type stockEntry struct {
	kind    string
	state   stockState
	since   time.Time // stockGone: when the device learned it
	expires time.Time // last-resort prekeys
}

// stock is kept inside Device and guarded by Device.mu.
type stock struct {
	entries     map[uint64]*stockEntry
	hasAccepted bool
	accepted    uint64    // highest prekey id the post office accepted
	lostTrack   bool      // a status did not fit, or a request got no answer
	stockFrom   time.Time // when the current one-time stock began: registration, or when the last replace was made
	pending     []byte    // body of a replace that has no answer yet
	pendingMade time.Time // when it was made
	pendingIDs  []uint64
}

// ErrReplacePending is returned when a new replace is asked for while the
// bytes of an earlier one still wait for an answer.
var ErrReplacePending = errors.New("dearpost: a stock replace still waits for its answer")

func (s *stock) entry(id uint64) *stockEntry {
	if s.entries == nil {
		s.entries = map[uint64]*stockEntry{}
	}
	e := s.entries[id]
	if e == nil {
		e = &stockEntry{}
		s.entries[id] = e
	}
	return e
}

// made records a prekey just created; called by MakePrekeys.
func (s *stock) made(p Prekey) {
	e := s.entry(p.PrekeyID)
	e.kind, e.state = p.Kind, stockMade
	if p.Kind == PrekeyLastResort {
		e.expires = time.Unix(int64(p.Expires), 0)
	}
}

func (s *stock) gone(id uint64, now time.Time) {
	if e := s.entries[id]; e != nil && e.state != stockGone {
		e.state, e.since = stockGone, now
	}
}

// accept marks prekeys as stored at the post office. A new last-resort
// prekey ends the hand-out of older ones that expire no later: the post
// office hands out the newest unexpired one. One that expired before was
// handed out no longer from then on.
func (s *stock) accept(keys []Prekey, now time.Time) {
	for _, p := range keys {
		e := s.entry(p.PrekeyID)
		e.kind = p.Kind
		if e.state != stockGone {
			e.state = stockHeld
		}
		if !s.hasAccepted || p.PrekeyID > s.accepted {
			s.accepted, s.hasAccepted = p.PrekeyID, true
		}
		if p.Kind == PrekeyLastResort {
			e.expires = time.Unix(int64(p.Expires), 0)
			for id, o := range s.entries {
				if id != p.PrekeyID && o.kind == PrekeyLastResort && o.state != stockGone && id < p.PrekeyID && !e.expires.Before(o.expires) {
					since := now
					if o.expires.Before(now) && !o.expires.IsZero() {
						since = o.expires
					}
					s.gone(id, since)
				}
			}
		}
	}
}

// reconcile applies the inference of section 6.3 to a status that answers
// one of the device's own requests. It returns false when the device has
// lost track of its stock and must replace it.
func (s *stock) reconcile(st PrekeysStatus, now time.Time) bool {
	if s.lostTrack {
		return false
	}
	var want uint64
	if s.hasAccepted {
		want = s.accepted + 1
	}
	var held []uint64
	for id, e := range s.entries {
		switch {
		case e.kind != PrekeyOneTime:
		case e.state == stockUnsure || e.state == stockMade:
			s.lostTrack = true
			return false
		case e.state == stockHeld:
			held = append(held, id)
		}
	}
	if st.NextPrekeyID != want || st.OneTimeLeft < 0 || st.OneTimeLeft > len(held) {
		s.lostTrack = true
		return false
	}
	slices.Sort(held)
	for _, id := range held[:len(held)-st.OneTimeLeft] {
		s.gone(id, now) // claimed: the post office holds only the highest
	}
	return true
}

// RegisteredPrekeys records the prekeys of an accepted registration: they
// are the device's first stock.
func (d *Device) RegisteredPrekeys(keys []Prekey, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stock.accept(keys, now)
	d.stock.stockFrom = now
}

// PrekeysAccepted records an upload answered 2xx with its status and applies
// the inference. It returns false when the device lost track of its stock.
func (d *Device) PrekeysAccepted(keys []Prekey, st PrekeysStatus, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stock.accept(keys, now)
	return d.stock.reconcile(st, now)
}

// PrekeysRefused records a request refused with a 4xx answer that the device
// does not send again: its prekeys were never stored. Their private parts go
// after PrekeyGrace like every other prekey that is no longer handed out.
// A conflict (409) means the device's view of its stock is wrong, so it has
// lost track.
func (d *Device) PrekeysRefused(keys []Prekey, conflict bool, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range keys {
		d.stock.gone(p.PrekeyID, now)
	}
	d.stock.lostTrack = d.stock.lostTrack || conflict
}

// PrekeysUnanswered records an upload that got no answer: its prekeys may
// or may not be stored, so the device has lost track until a replace.
func (d *Device) PrekeysUnanswered(keys []Prekey) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range keys {
		if e := d.stock.entries[p.PrekeyID]; e != nil && e.state == stockMade {
			e.state = stockUnsure
		}
	}
	d.stock.lostTrack = true
}

// Reconcile applies a status that answered the device's own request (an
// upload with no prekeys). It returns false when the device lost track.
func (d *Device) Reconcile(st PrekeysStatus, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stock.reconcile(st, now)
}

// SkipPrekeyIDs makes sure the next prekey id is at least next, as learned
// from a status (after a restore from a backup, or a 409 answer).
func (d *Device) SkipPrekeyIDs(next uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if next > d.nextPrekey {
		d.nextPrekey = next
	}
}

// MakeReplace creates a new one-time stock of n prekeys (1 to
// MaxOneTimeStock) and a new last-resort prekey, and returns the body of the
// stock replace. The body is kept until ReplaceAccepted or ReplaceRefused,
// and PendingReplace returns it for retries.
func (d *Device) MakeReplace(n int, now time.Time) ([]byte, error) {
	n = min(max(n, 1), MaxOneTimeStock)
	d.mu.Lock()
	pending := d.stock.pending != nil
	d.mu.Unlock()
	if pending {
		return nil, ErrReplacePending
	}
	keys, err := d.MakePrekeys(n, true, now)
	if err != nil {
		return nil, err
	}
	body, err := Marshal(PrekeyReplace{Address: d.Address, Prekeys: keys})
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stock.pending, d.stock.pendingMade = body, now
	d.stock.pendingIDs = d.stock.pendingIDs[:0]
	for _, p := range keys {
		d.stock.pendingIDs = append(d.stock.pendingIDs, p.PrekeyID)
	}
	return body, nil
}

// PendingReplace returns the bytes of a replace that has no answer yet, or
// nil. A device sends exactly these bytes again until it gets an answer.
func (d *Device) PendingReplace() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.stock.pending
}

// ReplaceAccepted records the 200 answer to the pending replace: every
// one-time prekey from before it is no longer handed out, the new ones are
// the stock. It returns false when the status does not fit.
func (d *Device) ReplaceAccepted(st PrekeysStatus, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stock.pending == nil {
		return false
	}
	var r PrekeyReplace
	if err := Unmarshal(d.stock.pending, &r); err != nil {
		return false
	}
	for id, e := range d.stock.entries {
		if e.kind == PrekeyOneTime && !slices.Contains(d.stock.pendingIDs, id) {
			d.stock.gone(id, now)
		}
	}
	d.stock.accept(r.Prekeys, now)
	d.stock.pending, d.stock.pendingIDs = nil, nil
	d.stock.lostTrack = false
	// Not from the answer, which may come days later: the last-resort prekey
	// lives from when it was made.
	d.stock.stockFrom = d.stock.pendingMade
	return d.stock.reconcile(st, now)
}

// ReplaceRefused records a refusal of the pending replace that the device
// does not send again (400, 409, 413). Nothing of it was stored.
func (d *Device) ReplaceRefused(now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, id := range d.stock.pendingIDs {
		d.stock.gone(id, now)
	}
	d.stock.pending, d.stock.pendingIDs = nil, nil
}

// NeedsReplace reports whether the device must replace its stock: it lost
// track, a replace waits for its answer, or the stock is StockRotation old
// less UpkeepEvery, so that the rotation is done within StockRotation.
func (d *Device) NeedsReplace(now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := &d.stock
	return s.lostTrack || s.pending != nil || s.stockFrom.IsZero() || !now.Before(s.stockFrom.Add(StockRotation-UpkeepEvery))
}

// PrunePrekeys deletes the private parts of prekeys that the post office
// stopped handing out at least PrekeyGrace ago, and returns how many it
// deleted. A last-resort prekey stops being handed out at its expiry. Call
// it only after a signed request to the post office succeeded, which shows
// that now is within the post office's tolerance (section 9.2): a clock far
// ahead would delete private parts that letters still need.
func (d *Device) PrunePrekeys(now time.Time) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for id, e := range d.stock.entries {
		if e.kind == PrekeyLastResort && e.state != stockGone && !e.expires.IsZero() && !now.Before(e.expires) {
			e.state, e.since = stockGone, e.expires
		}
		if e.state != stockGone || now.Before(e.since.Add(PrekeyGrace)) {
			continue
		}
		if _, ok := d.prekeys[id]; ok {
			delete(d.prekeys, id)
			n++
		}
		delete(d.lastResort, id)
		delete(d.stock.entries, id)
	}
	return n
}

// opened forgets a one-time prekey whose envelope the device opened; its
// private part is already deleted. Called by Open.
func (s *stock) opened(id uint64) {
	if e := s.entries[id]; e != nil && e.kind == PrekeyOneTime {
		delete(s.entries, id)
	}
}

// StockView is a snapshot of what a device knows about its prekeys.
type StockView struct {
	Held      []uint64 // one-time prekeys the post office may still hand out
	Gone      []uint64 // prekeys no longer handed out whose private parts are still kept
	Unsure    []uint64 // prekeys of a request that got no answer
	LostTrack bool
	Next      uint64 // the id the device gives its next prekey
}

// Stock returns a snapshot of the device's prekey bookkeeping, ids sorted.
func (d *Device) Stock() StockView {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := StockView{LostTrack: d.stock.lostTrack, Next: d.nextPrekey}
	for id, e := range d.stock.entries {
		switch {
		case e.state == stockGone:
			v.Gone = append(v.Gone, id)
		case e.state == stockUnsure:
			v.Unsure = append(v.Unsure, id)
		case e.state == stockHeld && e.kind == PrekeyOneTime:
			v.Held = append(v.Held, id)
		}
	}
	slices.Sort(v.Held)
	slices.Sort(v.Gone)
	slices.Sort(v.Unsure)
	return v
}

// HasPrekey reports whether the device still keeps the private part of a
// prekey.
func (d *Device) HasPrekey(id uint64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.prekeys[id]
	return ok
}

// RestoreDevice rebuilds a device from its keys after its prekey state was
// lost, as after a restore from a backup. It holds no private prekeys and
// knows nothing of its stock, so its first upkeep replaces the stock, and
// it learns the post office's next_prekey_id from the 409 that answers its
// first replace if its own ids are too low.
func RestoreDevice(identity, key *SigningKey, cert DeviceCertificate) *Device {
	return &Device{
		Address:    cert.Address,
		Identity:   identity,
		Key:        key,
		ID:         cert.DeviceID,
		Cert:       cert,
		prekeys:    map[uint64][]byte{},
		lastResort: map[uint64]bool{},
		nextPrekey: 1,
	}
}
