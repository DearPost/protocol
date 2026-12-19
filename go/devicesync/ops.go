package devicesync

import (
	"encoding/hex"
	"errors"
)

// Replica is one device: its state, its hybrid logical clock, and which
// letters it may not show yet. The operations are what the device writes
// for each action of the owner and each automatic event (SYNC.md 6.6).
// Every operation takes the device's own clock reading in milliseconds.
type Replica struct {
	State *State
	// HLC is the latest stamp this device issued or merged.
	HLC Stamp
	// Hidden are letters this device holds but may not show yet (its
	// delivery hour has not come). Local, never synchronised.
	Hidden map[EnvelopeID]bool
}

// NewReplica returns an empty device.
func NewReplica() *Replica {
	return &Replica{State: NewState(), Hidden: map[EnvelopeID]bool{}}
}

// Stamp issues the next stamp: later than every stamp the device has seen,
// and not earlier than its clock, but never above MaxStamp (SYNC.md 5.1).
func (r *Replica) Stamp(now Stamp) Stamp {
	// now is now_ms of SYNC.md 5.1, as Now gives it.
	r.HLC = min(max(r.HLC+1, now), MaxStamp)
	return r.HLC
}

// Now is now_ms of SYNC.md 5.1: the device's clock corrected to its post
// office's time, but never more than MaxAhead ahead of the device's own
// clock, so a post office with a wrong time cannot push the stamps of the
// owner's devices to MaxStamp, where later decisions no longer win.
func Now(office, device Stamp) Stamp { return min(office, device+MaxAhead) }

// Merge joins another device's state (or part of it) into this device and
// moves the clock past every stamp in it.
func (r *Replica) Merge(in *State) {
	r.State = Join(r.State, in)
	r.HLC = max(r.HLC, in.MaxStamp())
}

// SyncFrom merges what another own device sent. A letter this device did
// not hold waits for this device's own delivery hour.
//
// What a letter caused travels with the letter's envelope id (a key's
// first letter, an invitation's answer), so this device holds it until
// its own delivery hour too: every envelope id that arrives and that
// this device does not already show is held.
func (r *Replica) SyncFrom(in *State) {
	hold := func(id EnvelopeID) {
		// Held unless this device already shows the letter: it holds its
		// head (or its deletion) and its delivery hour has come.
		if l, ok := r.State.Letters[id]; !ok || (l.Head == nil && !l.Deleted) || r.Hidden[id] {
			r.Hidden[id] = true
		}
	}
	for id := range in.Letters {
		hold(id)
	}
	for _, c := range in.Contacts {
		for _, k := range c.Keys {
			if k.Mail != nil {
				hold(k.Mail.Via)
			}
		}
	}
	for _, inv := range in.Invitations {
		if inv.Claim != nil {
			hold(inv.Claim.Via)
		}
	}
	r.Merge(in)
}

// Deliver is this device's delivery hour: every letter it holds may show.
func (r *Replica) Deliver() { r.Hidden = map[EnvelopeID]bool{} }

func (r *Replica) visible() Visible {
	return func(id EnvelopeID) bool { return !r.Hidden[id] }
}

// View is what this device shows and acts on now.
func (r *Replica) View() View { return ViewOf(r.State, r.visible()) }

func (r *Replica) apply(s *State) { r.Merge(s) }

func one(address string, c *Contact) *State {
	s := NewState()
	s.Contacts[address] = c
	return s
}

func stampPtr(t Stamp) *Stamp { return &t }

func keyOnly(fp Fingerprint, k *KeyEntry) *Contact {
	return &Contact{Keys: map[Fingerprint]*KeyEntry{fp: k}}
}

func accept(t Stamp) *Decision { return &Decision{T: t, V: VerdictAccept} }

// statusOf is the status of fp in the device's visible view of address.
func (r *Replica) visibleKeys(address string) (ContactView, map[Fingerprint]string) {
	s := r.State.Filter(r.visible())
	cv, st, _ := contactView(s, address, s.Contacts[address])
	return cv, st
}

// unvettedCount counts keys of address without any decision or vouch.
func (r *Replica) unvettedCount(address string) int {
	c := r.State.Contacts[address]
	if c == nil {
		return 0
	}
	n := 0
	for _, k := range c.Keys {
		if k.Verdict == nil && k.Person == nil && k.Invite == nil {
			n++
		}
	}
	return n
}

// mayRecord tells whether a key seen in a letter or a lookup may get an
// entry: a stranger who signs with ever new keys cannot grow a contact.
func (r *Replica) mayRecord(address string, fp Fingerprint) bool {
	if c := r.State.Contacts[address]; c != nil && c.Keys[fp] != nil {
		return true
	}
	return r.unvettedCount(address) < MaxUnvettedRecorded
}

// LookUp records a key that a lookup of the address returned, when the
// owner started the lookup (writing to the address, adding the contact).
// A fetch made to open or check a letter records nothing: it would show
// the letter's key on other devices before their delivery hour.
func (r *Replica) LookUp(now Stamp, address string, fp Fingerprint) {
	t := r.Stamp(now)
	if !r.mayRecord(address, fp) {
		return
	}
	r.apply(one(address, keyOnly(fp, &KeyEntry{Look: stampPtr(t)})))
}

// ReceiveLetter stores a letter fetched from the post office, with
// everything it causes: a letter of type "letter" shows its sender's key,
// and one carrying the token of an invitation of the owner answers that
// invitation. The head's From is the address of the sender certificate.
func (r *Replica) ReceiveLetter(now Stamp, id EnvelopeID, head *LetterHead) {
	t := r.Stamp(now)
	s := NewState()
	s.Letters[id] = &Letter{Head: head, Received: stampPtr(t)}
	if head.Type == TypeLetter && head.Sender != nil {
		if r.mayRecord(head.From, *head.Sender) {
			s.Contacts[head.From] = keyOnly(*head.Sender, &KeyEntry{Mail: &MailSeen{T: t, Via: id}})
		}
		if head.Token != nil {
			if inv := r.State.Invitations[*head.Token]; inv != nil && inv.Created != nil && t <= *inv.Created+InvitationWindow {
				s.Invitations[*head.Token] = &Invitation{Claim: &Claim{T: t, Address: head.From, Key: *head.Sender, Via: id}}
			}
		}
	}
	r.apply(s)
}

// settle writes the owner's choice of fp at t: every other key the owner
// can see on this device is retired if it was the current key, and
// refused if it waited.
func (r *Replica) settle(t Stamp, address string, fp Fingerprint, person bool) {
	_, statuses := r.visibleKeys(address)
	c := keyOnly(fp, &KeyEntry{Verdict: accept(t)})
	if person {
		c.Keys[fp].Person = stampPtr(t)
	}
	for k, st := range statuses {
		if k == fp {
			continue
		}
		switch st {
		case StatusCurrent:
			c.Keys[k] = r.against(address, k, t, VerdictRetire)
		case StatusPending:
			c.Keys[k] = r.against(address, k, t, VerdictRefuse)
		}
	}
	r.apply(one(address, c))
}

// against is a decision against a key at t. It overrules the key's
// in-person comparison, which the owner sees on this device.
func (r *Replica) against(address string, fp Fingerprint, t Stamp, verdict string) *KeyEntry {
	k := &KeyEntry{Verdict: &Decision{T: t, V: verdict}}
	if c := r.State.Contacts[address]; c != nil && c.Keys[fp] != nil && c.Keys[fp].Person != nil {
		p := *c.Keys[fp].Person
		k.Person, k.Overruled = &p, &p
	}
	return k
}

// TrustKey is the owner choosing fp as the contact's key.
func (r *Replica) TrustKey(now Stamp, address string, fp Fingerprint) {
	r.settle(r.Stamp(now), address, fp, false)
}

// ErrNoCurrentKey is returned by KeepCurrent when no key is current.
var ErrNoCurrentKey = errors.New("devicesync: no current key")

// KeepCurrent is the owner keeping the current key over every waiting one.
func (r *Replica) KeepCurrent(now Stamp, address string) error {
	cv, _ := r.visibleKeys(address)
	if cv.Current == "" {
		r.Stamp(now)
		return ErrNoCurrentKey
	}
	var fp Fingerprint
	b, _ := hex.DecodeString(cv.Current)
	copy(fp[:], b)
	r.TrustKey(now, address, fp)
	return nil
}

// RefuseKey is the owner refusing one key.
func (r *Replica) RefuseKey(now Stamp, address string, fp Fingerprint) {
	t := r.Stamp(now)
	r.apply(one(address, keyOnly(fp, r.against(address, fp, t, VerdictRefuse))))
}

// ScanInPerson is the owner comparing fp with the contact face to face
// (a QR code or the safety code). It settles every key toward fp, also a
// key refused before.
func (r *Replica) ScanInPerson(now Stamp, address string, fp Fingerprint) {
	r.settle(r.Stamp(now), address, fp, true)
}

// OpenInvitation is the owner opening the contact's invitation link, which
// names fp and carries the token for the owner's first letter. A link
// never brings back a key the owner refused or moved away from.
func (r *Replica) OpenInvitation(now Stamp, address string, fp Fingerprint, token []byte) {
	t := r.Stamp(now)
	k := &KeyEntry{Invite: stampPtr(t)}
	var cur *Decision
	if c := r.State.Contacts[address]; c != nil && c.Keys[fp] != nil {
		cur = c.Keys[fp].Verdict
	}
	if cur == nil || cur.V == VerdictAccept {
		k.Verdict = accept(t)
	}
	c := keyOnly(fp, k)
	c.AnswerToken = &LWW{T: t, V: enc(append([]byte{}, token...))}
	r.apply(one(address, c))
}

// UseAnswerToken is the owner's first letter to the contact leaving with
// the token: it is not sent again.
func (r *Replica) UseAnswerToken(now Stamp, address string) {
	t := r.Stamp(now)
	r.apply(one(address, &Contact{AnswerToken: &LWW{T: t, V: enc([]byte{})}}))
}

// SetRelation is the owner accepting (contact), declining or unblocking
// (declined), or blocking the address. Accepting or declining a blocked
// address lifts the block the device shows.
func (r *Replica) SetRelation(now Stamp, address, relation string) {
	t := r.Stamp(now)
	if relation == RelationBlocked {
		r.apply(one(address, &Contact{Blocked: stampPtr(t)}))
		return
	}
	c := &Contact{Relation: &Decision{T: t, V: relation}}
	if cur := r.State.Contacts[address]; cur != nil && cur.isBlocked() {
		c.Blocked, c.Unblocked = stampPtr(*cur.Blocked), stampPtr(*cur.Blocked)
	}
	r.apply(one(address, c))
}

// Rename is the owner naming the contact.
func (r *Replica) Rename(now Stamp, address, name string) {
	t := r.Stamp(now)
	r.apply(one(address, &Contact{Name: &LWW{T: t, V: enc(name)}}))
}

// CreateInvitation is the owner making an invitation link.
func (r *Replica) CreateInvitation(now Stamp, token Token, oldEmail string) {
	t := r.Stamp(now)
	inv := &Invitation{Created: stampPtr(t)}
	if oldEmail != "" {
		inv.OldEmail = &oldEmail
	}
	s := NewState()
	s.Invitations[token] = inv
	r.apply(s)
}

// ClaimHeld answers an invitation for a letter this device already holds
// when the invitation reaches it later (SYNC.md 6.5).
func (r *Replica) ClaimHeld(now Stamp) {
	t := r.Stamp(now)
	s := NewState()
	for id, l := range r.State.Letters {
		if l.Deleted || l.Head == nil || l.Head.Type != TypeLetter || l.Head.Token == nil || l.Head.Sender == nil {
			continue
		}
		inv := r.State.Invitations[*l.Head.Token]
		if inv == nil || inv.Created == nil || inv.Claim != nil || t > *inv.Created+InvitationWindow {
			continue
		}
		cl := &Invitation{Claim: &Claim{T: t, Address: l.Head.From, Key: *l.Head.Sender, Via: id}}
		if cur := s.Invitations[*l.Head.Token]; cur != nil {
			cl = joinInvitation(cur, cl)
		}
		s.Invitations[*l.Head.Token] = cl
	}
	r.apply(s)
}

func (r *Replica) letter(now Stamp, id EnvelopeID, l *Letter) {
	r.Stamp(now)
	s := NewState()
	s.Letters[id] = l
	r.apply(s)
}

// OpenLetter is the owner opening a letter.
func (r *Replica) OpenLetter(now Stamp, id EnvelopeID) { r.letter(now, id, &Letter{Opened: true}) }

// DeleteLetter is the owner deleting a letter.
func (r *Replica) DeleteLetter(now Stamp, id EnvelopeID) { r.letter(now, id, &Letter{Deleted: true}) }

// MarkRevokedDevice records that a letter was signed by a device its
// sender's record revokes.
func (r *Replica) MarkRevokedDevice(now Stamp, id EnvelopeID) {
	r.letter(now, id, &Letter{RevokedDevice: true})
}

// MarkEarlierCopy records that an earlier copy of a returned letter may
// have reached a key the owner replaced.
func (r *Replica) MarkEarlierCopy(now Stamp, id EnvelopeID) {
	r.letter(now, id, &Letter{EarlierCopy: true})
}

// MarkMayHaveArrived records that a returned letter may have reached the
// person after all: an upload of it got no answer.
func (r *Replica) MarkMayHaveArrived(now Stamp, id EnvelopeID) {
	r.letter(now, id, &Letter{MayHaveArrived: true})
}

// RenameDevice is the owner naming one of their devices.
func (r *Replica) RenameDevice(now Stamp, id DeviceID, name string) {
	t := r.Stamp(now)
	s := NewState()
	s.Devices[id] = &Device{Name: &LWW{T: t, V: enc(name)}}
	r.apply(s)
}

// SetSchedule is the owner choosing the delivery hour.
func (r *Replica) SetSchedule(now Stamp, every, at uint64) {
	t := r.Stamp(now)
	s := NewState()
	s.Settings = &Settings{Schedule: &LWW{T: t, V: enc(Schedule{Every: every, At: at})}}
	r.apply(s)
}

// SetExt writes an extension field, as a later version of this package
// would write a field this one does not know.
func (r *Replica) SetExt(now Stamp, address, field string, value any) {
	t := r.Stamp(now)
	if c := r.State.Contacts[address]; c != nil && len(c.Ext) >= MaxExtFields {
		if _, ok := c.Ext[field]; !ok {
			return
		}
	}
	r.apply(one(address, &Contact{Ext: Ext{field: {T: t, V: enc(value)}}}))
}
