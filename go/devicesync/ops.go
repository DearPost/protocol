package devicesync

import (
	"bytes"
	"errors"
	"slices"

	"github.com/DearPost/protocol/go/dearpost"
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
	// Arrived is when each letter this device fetched from its post office
	// reached the owner: when the post office accepted it, counted back on
	// this device's clock (SYNC.md 7.1). Local, never synchronised. A
	// letter without it reached the owner at its received.
	Arrived map[EnvelopeID]Stamp
}

// NewReplica returns an empty device.
func NewReplica() *Replica {
	return &Replica{State: NewState(), Hidden: map[EnvelopeID]bool{}, Arrived: map[EnvelopeID]Stamp{}}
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
// not hold waits for this device's own delivery hour, unless another own
// device already shows it (SYNC.md 7.1).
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
	// What another own device shows, or the owner opened, shows here at
	// once, with what it caused.
	for id := range r.Hidden {
		if r.ShownElsewhere(id) {
			delete(r.Hidden, id)
		}
	}
}

// ShownElsewhere: another own device shows the letter (it is marked shown
// or opened), so this device does not hold it.
func (r *Replica) ShownElsewhere(id EnvelopeID) bool {
	l := r.State.Letters[id]
	return l != nil && (l.Shown || l.Opened)
}

// Hold keeps a letter this device stored from its post office until its
// own delivery hour, unless another own device already shows it.
func (r *Replica) Hold(id EnvelopeID) {
	if !r.ShownElsewhere(id) {
		r.Hidden[id] = true
	}
}

// Fetched records when a letter this device fetched from its post office
// reached the owner: accepted, the post office's time of acceptance,
// counted back on this device's clock (SYNC.md 7.1).
func (r *Replica) Fetched(id EnvelopeID, accepted Stamp) {
	if r.Arrived == nil {
		r.Arrived = map[EnvelopeID]Stamp{}
	}
	r.Arrived[id] = accepted
}

// reached is when a letter this device holds reached the owner (SYNC.md
// 7.1): when its post office accepted it, if this device fetched it, or
// else its received. False when the device holds no head of the letter,
// so nothing says when it came: a deletion, or what a letter caused that
// has not arrived itself.
func (r *Replica) reached(id EnvelopeID) (Stamp, bool) {
	l := r.State.Letters[id]
	if l == nil || l.Head == nil {
		return 0, false
	}
	if at, ok := r.Arrived[id]; ok {
		return at, true
	}
	if l.Received != nil {
		return *l.Received, true
	}
	return 0, false
}

// Deliver carries out the delivery hour whose time of the schedule is
// hour (Clock.Run), at now: every letter this device holds that reached
// the owner before hour shows, with one notification, and is marked
// shown, so that the owner's other devices show it at once. A letter that
// reached the owner at hour or later stays held for the next delivery
// hour, also when the device carries the hour out late. What the device
// holds without a head of its letter cannot be dated and shows too.
// Deliver returns the letters it shows, in order of id.
func (r *Replica) Deliver(now, hour Stamp) []EnvelopeID {
	s := NewState()
	var out []EnvelopeID
	for id := range r.Hidden {
		if at, ok := r.reached(id); ok && at >= hour {
			continue
		}
		delete(r.Hidden, id)
		if l := r.State.Letters[id]; l != nil && l.Head != nil {
			out = append(out, id)
			if !l.Shown && !l.Opened {
				s.Letters[id] = &Letter{Shown: true}
			}
		}
	}
	if len(s.Letters) > 0 {
		r.Stamp(now)
		r.apply(s)
	}
	slices.SortFunc(out, func(a, b EnvelopeID) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// ShowArrivedBefore shows at once every letter this device holds that
// reached the owner before at (Clock.ShowsBefore): the delivery hour that
// shows it has passed on this device, which got the letter only after
// it, or the device was not set up for that hour. It marks each such
// letter shown, as a delivery hour does: a device that has the letter
// only from another own device dates it later, by its received, and
// would otherwise hold it until its own next delivery hour.
func (r *Replica) ShowArrivedBefore(now, at Stamp) {
	s := NewState()
	for id := range r.Hidden {
		if t, ok := r.reached(id); ok && t < at {
			delete(r.Hidden, id)
			if l := r.State.Letters[id]; l != nil && l.Head != nil && !l.Shown && !l.Opened {
				s.Letters[id] = &Letter{Shown: true}
			}
		}
	}
	if len(s.Letters) > 0 {
		r.Stamp(now)
		r.apply(s)
	}
}

// ShowOverdue shows at once every letter of fetched, those this device has
// just taken from its post office and stored, that the post office accepted
// WaitedLong or longer ago (SYNC.md 6.7 step 7), and marks it shown, so that
// the owner's other devices show it too. Such a letter waited while the
// owner opened no device, and the post office may have said so with a visible
// push (PROTOCOL.md 11.7), so it never waits for an hour that is still to
// come. The hours alone do not give that: the night the clocks go back, or
// a new schedule, leaves more than a day between two of them. A letter the
// device held before keeps waiting for its delivery hour. A delivery hour
// that is due comes first. ShowOverdue returns the letters it shows, in
// order of id.
func (r *Replica) ShowOverdue(now Stamp, fetched []EnvelopeID) []EnvelopeID {
	s := NewState()
	var out []EnvelopeID
	for _, id := range fetched {
		at, ok := r.reached(id)
		if !r.Hidden[id] || !ok || at+WaitedLong > now {
			continue
		}
		delete(r.Hidden, id)
		out = append(out, id)
		s.Letters[id] = &Letter{Shown: true}
	}
	if len(s.Letters) > 0 {
		r.Stamp(now)
		r.apply(s)
	}
	slices.SortFunc(out, func(a, b EnvelopeID) int { return bytes.Compare(a[:], b[:]) })
	return out
}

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

// contact is the contact with the address as this device shows it, also
// when there is none yet.
func (r *Replica) contact(address string) *analysis {
	s := r.State.Filter(r.visible())
	p := peopleOf(s)
	return analyze(s, p, p.of(address))
}

// everywhere writes c to every address of a contact: what the owner
// decides about a person holds wherever the person is.
func everywhere(addrs []string, c func(address string) *Contact) *State {
	s := NewState()
	for _, a := range addrs {
		s.Contacts[a] = c(a)
	}
	return s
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
// entry: a stranger who signs with ever new keys, or writes from ever new
// addresses, cannot grow a contact.
func (r *Replica) mayRecord(address string, fp Fingerprint) bool {
	if c := r.State.Contacts[address]; c != nil && c.Keys[fp] != nil {
		return true
	}
	places := 0
	for _, c := range r.State.Contacts {
		if c.Keys[fp] != nil {
			places++
		}
	}
	return places < MaxAddressesRecorded && r.unvettedCount(address) < MaxUnvettedRecorded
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

// Mismatch records that a code or a link named a key for the address that
// the lookup it started did not return: the lookup returned fp instead
// (SYNC.md 6.6). The device writes the lookup and contradicted on fp,
// and nothing of the code or the link: anyone can make one that names an
// address with another person's key. fp is then doubted on every device
// until the owner trusts or refuses it, keeps another key, or compares fp
// by the code. A link or a code kept on the device while it was offline
// is looked up, and this written, once the device can look the address up.
func (r *Replica) Mismatch(now Stamp, address string, fp Fingerprint) {
	t := r.Stamp(now)
	if !r.mayRecord(address, fp) {
		return
	}
	r.apply(one(address, keyOnly(fp, &KeyEntry{Look: stampPtr(t), Contradicted: stampPtr(t)})))
}

// FindPerson records where a person is now: a check found address alive
// under the identity key fp (SYNC.md 6.8), also when the check found the
// person still at the present address. It writes nothing unless fp is the
// current key of a contact on this device, and nothing if the address is
// already the present one and a check found the person there before.
func (r *Replica) FindPerson(now Stamp, address string, fp Fingerprint) {
	t := r.Stamp(now)
	s := r.State.Filter(r.visible())
	p := peopleOf(s)
	known := false
	for addr, x := range p.places {
		if _, ok := x.sights[fp]; !ok {
			continue
		}
		a := analyze(s, p, p.of(addr))
		if a.current != nil && a.current.fp == fp && a.present {
			if a.view.Address == address && p.places[address].sights[fp].found > 0 {
				return
			}
			known = true
		}
	}
	if known && r.mayRecord(address, fp) {
		r.apply(one(address, keyOnly(fp, &KeyEntry{Look: stampPtr(t), Found: stampPtr(t)})))
	}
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

// settle writes the owner's choice of fp at t, at every address of the
// contact: every other key the owner can see on this device is retired if
// it was the current key, and refused if it waited.
func (r *Replica) settle(t Stamp, address string, fp Fingerprint, person bool) {
	who := r.contact(address)
	r.apply(everywhere(who.who.addrs, func(a string) *Contact {
		c := keyOnly(fp, &KeyEntry{Verdict: accept(t)})
		if person && a == address {
			c.Keys[fp].Person = stampPtr(t)
		}
		for k, st := range who.statuses {
			if k == fp {
				continue
			}
			switch st {
			case StatusCurrent:
				c.Keys[k] = r.against(a, k, t, VerdictRetire)
			case StatusPending:
				c.Keys[k] = r.against(a, k, t, VerdictRefuse)
			}
		}
		return c
	}))
}

// against is a decision against a key at t. It overrules the key's
// comparison by the code, which the owner sees on this device.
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
	a := r.contact(address)
	if a.current == nil {
		r.Stamp(now)
		return ErrNoCurrentKey
	}
	r.TrustKey(now, address, a.current.fp)
	return nil
}

// RefuseKey is the owner refusing one key of a contact.
func (r *Replica) RefuseKey(now Stamp, address string, fp Fingerprint) {
	t := r.Stamp(now)
	r.apply(everywhere(r.contact(address).who.addrs, func(a string) *Contact {
		return keyOnly(fp, r.against(a, fp, t, VerdictRefuse))
	}))
}

// ScanInPerson is the owner comparing fp with the contact by the code: the
// safety code, or an invitation link marked as shown in a QR code
// (OpenLink). It settles every key toward fp, also a key refused before.
// The code names the address and the key, and a lookup of the address
// returned fp; if it returned another key, the device writes Mismatch.
func (r *Replica) ScanInPerson(now Stamp, address string, fp Fingerprint) {
	r.settle(r.Stamp(now), address, fp, true)
}

// OpenLink is the owner opening an invitation link (PROTOCOL.md 7.5),
// however it reached the app: a camera, a picture, or text. A link with
// the QR mark is the one the person's app shows as a QR code on their
// screen, so opening it compares the key by the code, as ScanInPerson,
// and keeps the link's token for the owner's first letter. A link without
// it only invites: OpenInvitation.
func (r *Replica) OpenLink(now Stamp, address string, fp Fingerprint, token []byte, qr bool) {
	if !qr {
		r.OpenInvitation(now, address, fp, token)
		return
	}
	t := r.Stamp(now)
	r.settle(t, address, fp, true)
	r.apply(one(address, &Contact{AnswerToken: &LWW{T: t, V: enc(append([]byte{}, token...))}}))
}

// OpenInvitation is the owner opening the contact's invitation link
// without the QR mark, which names fp and carries the token for the
// owner's first letter. Such a link only invites: it never brings back a
// key the owner refused or moved away from. OpenLink takes either link.
func (r *Replica) OpenInvitation(now Stamp, address string, fp Fingerprint, token []byte) {
	t := r.Stamp(now)
	k := &KeyEntry{Invite: stampPtr(t)}
	var cur *Decision
	for _, a := range r.contact(address).who.addrs {
		if c := r.State.Contacts[a]; c != nil && c.Keys[fp] != nil {
			cur = joinDecision(cur, c.Keys[fp].Verdict, verdictStrength)
		}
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
	r.apply(one(r.contact(address).who.home(), &Contact{AnswerToken: &LWW{T: t, V: enc([]byte{})}}))
}

// SetRelation is the owner accepting (contact), declining or blocking the
// contact (SYNC.md 6.6).
//
// A block goes to every address, and deletes every letter of the person
// that is in Requests (Block). The relation, like the name, stays with
// the home, so it is not lost if the addresses turn out to be two people.
// Declining deletes every letter from the contact's addresses that is in
// Requests, and lifts no block; accepting lifts every block the device
// holds for the contact, as Unblock does.
func (r *Replica) SetRelation(now Stamp, address, relation string) {
	if relation == RelationBlocked {
		r.block(now, address, false)
		return
	}
	t := r.Stamp(now)
	who := r.contact(address).who
	switch relation {
	case RelationContact:
		r.lift(address)
	case RelationDeclined:
		// What was in Requests before the decision: a letter that was in
		// the Mailbox moves to Requests and stays.
		r.deleteLetters(address, func(pl *placed, l *Letter, a *analysis) bool {
			return l.Head.Type == TypeLetter && pl.from == a && pl.base == SectionRequests
		})
	}
	r.apply(one(who.home(), &Contact{Relation: &Decision{T: t, V: relation}}))
}

// Block is the owner blocking the contact: SetRelation with blocked. The
// letters of the person received before the block stay where they were
// if they are in the Mailbox or Old Email; every one in Requests is
// deleted, and later ones do not show.
func (r *Replica) Block(now Stamp, address string) { r.block(now, address, false) }

// BlockAndDelete is the owner blocking the contact and deleting every
// letter of the person, in any section.
func (r *Replica) BlockAndDelete(now Stamp, address string) { r.block(now, address, true) }

// block writes `blocked` at every address of the contact that this device
// does not already hold as blocked: blocking again must not move the
// block later, or the letters that came between would show.
func (r *Replica) block(now Stamp, address string, all bool) {
	r.writeBlock(now, address)
	r.deleteLetters(address, func(pl *placed, l *Letter, a *analysis) bool {
		return pl.of(l, a) && (all || pl.base == SectionRequests)
	})
}

func (r *Replica) writeBlock(now Stamp, address string) {
	t := r.Stamp(now)
	s := NewState()
	for _, a := range r.contact(address).who.addrs {
		if c := r.State.Contacts[a]; c == nil || !c.isBlocked() {
			s.Contacts[a] = &Contact{Blocked: stampPtr(t)}
		}
	}
	r.apply(s)
}

// Unblock is the owner lifting the block of the contact. It writes
// nothing else: a contact stays a contact, and a declined address stays
// declined.
func (r *Replica) Unblock(now Stamp, address string) {
	r.Stamp(now)
	r.lift(address)
}

// lift lifts every block the device holds for the contact: of each of its
// addresses, also one that only a held letter connects with the contact,
// and of every address whose block makes it blocked by its keys. Each
// gets unblocked = the blocked the device holds there, the block the
// owner saw.
func (r *Replica) lift(address string) {
	vis := r.State.Filter(r.visible())
	p := peopleOf(vis)
	a := p.analyze(vis)[address]
	if a == nil {
		a = analyze(vis, p, p.of(address))
	}
	held := peopleOf(r.State).of(address)
	s := NewState()
	for _, x := range slices.Concat(a.who.addrs, held.addrs, a.blockedBy) {
		if cur := r.State.Contacts[x]; cur != nil && cur.isBlocked() {
			s.Contacts[x] = &Contact{Blocked: stampPtr(*cur.Blocked), Unblocked: stampPtr(*cur.Blocked)}
		}
	}
	r.apply(s)
}

// deleteLetters writes a deletion for every letter the device holds, also
// one held for the delivery hour, that del picks for the contact of the
// address. The contact is derived from everything the device holds, with
// held letters, and every address of the contact as the owner sees it
// counts, so a held letter that would split the contact misses nothing.
func (r *Replica) deleteLetters(address string, del func(pl *placed, l *Letter, a *analysis) bool) {
	p, analyses, targets := r.deletionTargets(address)
	s := NewState()
	for id, l := range r.State.Letters {
		if l.Deleted || l.Head == nil {
			continue
		}
		pl := placeLetter(l, analyses, p.blockedKeys)
		for _, a := range targets {
			if del(&pl, l, a) {
				s.Letters[id] = &Letter{Deleted: true}
				break
			}
		}
	}
	if len(s.Letters) > 0 {
		r.apply(s)
	}
}

// deletionTargets are the people of everything the device holds, with
// held letters, and the contacts whose letters a decision about the
// contact of the address deletes: the one at the address and the one at
// each address of the contact as the owner sees it.
func (r *Replica) deletionTargets(address string) (*people, map[string]*analysis, []*analysis) {
	p := peopleOf(r.State)
	analyses := p.analyze(r.State)
	var targets []*analysis
	for _, x := range slices.Concat([]string{address}, r.contact(address).who.addrs) {
		a := analyses[x]
		if a == nil {
			a = analyze(r.State, p, p.of(x))
		}
		if !slices.Contains(targets, a) {
			targets = append(targets, a)
		}
	}
	return p, analyses, targets
}

// SeparateAddress is the owner saying that an address is not the
// contact's, for example one from which a thief wrote with the person's
// old key (SYNC.md 6.8): every key seen or decided there is refused there,
// so none of them links it to the contact any more. The name and the
// relation stay with the contact, and so does every other address: the
// current key is written as accepted at each, with the stamp of the
// owner's acceptance if there is one, so a thief's address that was the
// only link between two of the person's addresses does not split them.
func (r *Replica) SeparateAddress(now Stamp, address string) {
	t := r.Stamp(now)
	s := r.State.Filter(r.visible())
	p := peopleOf(s)
	a := analyze(s, p, p.of(address))
	rest := slices.DeleteFunc(slices.Clone(a.who.addrs), func(x string) bool { return x == address })
	if len(rest) == 0 {
		return
	}
	own := &Contact{Keys: map[Fingerprint]*KeyEntry{}}
	refuse := func(fp Fingerprint) { own.Keys[fp] = r.against(address, fp, t, VerdictRefuse) }
	for fp := range a.statuses {
		refuse(fp)
	}
	// Also what a held letter showed there, so it does not link the
	// address again at the delivery hour.
	if pl := placesOf(r.State)[address]; pl != nil {
		for fp := range pl.sights {
			refuse(fp)
		}
	}
	out := NewState()
	out.Contacts[address] = own
	joined, _, _ := a.who.facts(s)
	if a.current != nil {
		keep := accept(t)
		if e := joined.Keys[a.current.fp]; e != nil && e.Verdict != nil && e.Verdict.V == VerdictAccept {
			keep = &Decision{T: e.Verdict.T, V: VerdictAccept}
		}
		for _, x := range rest {
			out.Contacts[x] = keyOnly(a.current.fp, &KeyEntry{Verdict: &Decision{T: keep.T, V: keep.V}})
		}
	}
	if c := s.Contacts[address]; c != nil && (c.Name != nil || c.Relation != nil) {
		kept := &Contact{Name: &LWW{T: t, V: enc(a.view.Name)}}
		own.Name, own.Relation = &LWW{T: t, V: enc("")}, &Decision{T: t, V: RelationDeclined}
		if joined.Relation != nil {
			kept.Relation = &Decision{T: t, V: joined.Relation.V}
		}
		if x := out.Contacts[rest[0]]; x != nil {
			kept.Keys = x.Keys
		}
		out.Contacts[rest[0]] = kept
	}
	r.apply(out)
}

// Rename is the owner naming the contact.
func (r *Replica) Rename(now Stamp, address, name string) {
	t := r.Stamp(now)
	r.apply(one(r.contact(address).who.home(), &Contact{Name: &LWW{T: t, V: enc(name)}}))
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

// TakeAddress records that the owner changed the address from left to to
// (SYNC.md 6.9).
func (r *Replica) TakeAddress(now Stamp, left, to string) {
	t := r.Stamp(now)
	s := NewState()
	s.Addresses[left] = &OwnAddress{}
	s.Addresses[to] = &OwnAddress{Taken: stampPtr(t)}
	r.apply(s)
}

// SetSchedule is the owner choosing the delivery hour. A schedule the
// owner cannot choose is never written.
func (r *Replica) SetSchedule(now Stamp, sch Schedule) {
	if sch.Validate() != nil {
		return
	}
	t := r.Stamp(now)
	s := NewState()
	s.Settings = &Settings{Schedule: &LWW{T: t, V: sch.Encode()}}
	r.apply(s)
}

// SetOwnName is the owner setting the name their letters from this
// address carry (SYNC.md 6.7), as they typed it: it is prepared as
// PROTOCOL.md 7.1.1 says, and "" removes it. A name that breaks the rules
// is never written; SetOwnName returns false for it.
func (r *Replica) SetOwnName(now Stamp, name string) bool {
	name, ok := dearpost.CleanWriterName(name)
	if !ok {
		return false
	}
	t := r.Stamp(now)
	s := NewState()
	s.Settings = &Settings{Name: &LWW{T: t, V: enc(name)}}
	r.apply(s)
	return true
}

// TakeWriterName gives the contact who wrote a letter the writer's name
// the letter carries, if the contact shows no name (SYNC.md 6.6): the
// contact takes a name from a letter once, and after that only the owner
// renames it. The app calls it when the letter shows on this device, and
// when the owner accepts a person, with the latest letter of theirs that
// carries a name. Only a letter this device shows in the Mailbox names a
// contact: a letter of a stranger, one signed by a key the owner does not
// trust, or one still held, names nobody. It reports whether it wrote.
func (r *Replica) TakeWriterName(now Stamp, id EnvelopeID) bool {
	l := r.State.Letters[id]
	if l == nil || l.Head == nil || l.Head.Type != TypeLetter || !dearpost.ValidWriterName(l.Head.Name) {
		return false
	}
	if lv, ok := r.View().Letter(id); !ok || lv.Section != SectionMailbox {
		return false
	}
	a := r.contact(l.Head.From)
	if a.view.Name != "" {
		return false
	}
	t := r.Stamp(now)
	r.apply(one(a.who.home(), &Contact{Name: &LWW{T: t, V: enc(l.Head.Name)}}))
	return true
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
