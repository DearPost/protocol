package devicesync

import (
	"bytes"
)

// EnvelopeID names a letter (the envelope id, PROTOCOL.md 7.2).
type EnvelopeID [16]byte

// Fingerprint is an identity fingerprint, SHA-256(cbor(identity key)).
type Fingerprint [32]byte

// Token is an invitation token (PROTOCOL.md 7.5).
type Token [16]byte

// DeviceID is a device id (PROTOCOL.md 6.2).
type DeviceID [16]byte

// LWW is a last-writer-wins register: the value with the later stamp wins,
// and on equal stamps the value whose deterministic encoding is larger.
// V is the deterministic CBOR encoding of the value.
type LWW struct {
	T Stamp
	V []byte
}

func (a LWW) less(b LWW) bool {
	if a.T != b.T {
		return a.T < b.T
	}
	return bytes.Compare(a.V, b.V) < 0
}

func joinLWW(a, b *LWW) *LWW {
	switch {
	case a == nil && b == nil:
		return nil
	case a == nil:
		return b.clone()
	case b == nil:
		return a.clone()
	case a.less(*b):
		return b.clone()
	default:
		return a.clone()
	}
}

func (a *LWW) clone() *LWW {
	if a == nil {
		return nil
	}
	return &LWW{T: a.T, V: append([]byte(nil), a.V...)}
}

// Ext holds extension fields: fields a version of this package does not
// know. Each is a last-writer-wins register, so every version merges them
// the same way and carries them on untouched (SYNC.md 8.2).
type Ext map[string]LWW

func joinExt(a, b Ext) Ext {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := Ext{}
	for k, v := range a {
		v := v
		out[k] = *joinLWW(&v, nil)
	}
	for k, v := range b {
		v := v
		if cur, ok := out[k]; ok {
			out[k] = *joinLWW(&cur, &v)
		} else {
			out[k] = *joinLWW(&v, nil)
		}
	}
	return out
}

func (e Ext) maxStamp() Stamp {
	var m Stamp
	for _, v := range e {
		m = max(m, v.T)
	}
	return m
}

// Decision is one decision of the owner: a value at a stamp. Of two
// decisions the later wins; on equal stamps the stronger value (a decline
// over an acceptance, a refusal over a trust).
type Decision struct {
	T Stamp
	V string
}

func joinDecision(a, b *Decision, strength func(string) int) *Decision {
	switch {
	case a == nil && b == nil:
		return nil
	case a == nil:
		x := *b
		return &x
	case b == nil:
		x := *a
		return &x
	}
	x := *a
	if b.T > a.T || (b.T == a.T && strength(b.V) > strength(a.V)) {
		x = *b
	}
	return &x
}

func (d *Decision) stamp() Stamp {
	if d == nil {
		return 0
	}
	return d.T
}

func (d *Decision) value() string {
	if d == nil {
		return ""
	}
	return d.V
}

// MailSeen is the first observation of a key in a letter.
type MailSeen struct {
	T   Stamp
	Via EnvelopeID
}

func joinMail(a, b *MailSeen) *MailSeen {
	switch {
	case a == nil && b == nil:
		return nil
	case a == nil:
		x := *b
		return &x
	case b == nil:
		x := *a
		return &x
	}
	if b.T < a.T || (b.T == a.T && bytes.Compare(b.Via[:], a.Via[:]) < 0) {
		x := *b
		return &x
	}
	x := *a
	return &x
}

func minStamp(a, b *Stamp) *Stamp {
	switch {
	case a == nil && b == nil:
		return nil
	case a == nil:
		x := *b
		return &x
	case b == nil:
		x := *a
		return &x
	}
	x := min(*a, *b)
	return &x
}

func maxStampPtr(a, b *Stamp) *Stamp {
	switch {
	case a == nil && b == nil:
		return nil
	case a == nil:
		x := *b
		return &x
	case b == nil:
		x := *a
		return &x
	}
	x := max(*a, *b)
	return &x
}

func ptrStamp(p *Stamp) Stamp {
	if p == nil {
		return 0
	}
	return *p
}

// KeyEntry is everything the owner's devices know about one identity key
// of a contact, by its fingerprint (SYNC.md 6.3).
type KeyEntry struct {
	// Mail is the first time a letter signed with this key was seen.
	Mail *MailSeen
	// Look is the first lookup of the address, started by the owner, that
	// returned the key.
	Look *Stamp
	// Found is the latest time a check found the person at the address
	// with this key, after a change of address (SYNC.md 6.8).
	Found *Stamp
	// Person is the latest time the owner compared this key by the code.
	Person *Stamp
	// Overruled is the latest comparison by the code of this key that the
	// owner overruled by a later decision against the key, made after
	// seeing that comparison. A comparison by the code after it still
	// counts (SYNC.md 7.2).
	Overruled *Stamp
	// Invite is the latest time the owner opened an invitation link that
	// names this key.
	Invite *Stamp
	// Contradicted is the latest code or link the owner opened that named
	// another key for the address while a lookup of the address returned
	// this one. It comes with Look and is encoded as the register
	// [stamp, true] (SYNC.md 8.2). While it is later than the verdict and
	// the latest comparison by the code, the key is doubted: never current,
	// and it waits for the owner's decision (SYNC.md 7.2).
	Contradicted *Stamp
	// Verdict is the owner's decision about the key.
	Verdict *Decision
	Ext     Ext
}

func (k *KeyEntry) clone() *KeyEntry {
	if k == nil {
		return nil
	}
	return joinKey(k, &KeyEntry{})
}

func joinKey(a, b *KeyEntry) *KeyEntry {
	return &KeyEntry{
		Mail:         joinMail(a.Mail, b.Mail),
		Look:         minStamp(a.Look, b.Look),
		Found:        maxStampPtr(a.Found, b.Found),
		Person:       maxStampPtr(a.Person, b.Person),
		Overruled:    maxStampPtr(a.Overruled, b.Overruled),
		Invite:       maxStampPtr(a.Invite, b.Invite),
		Contradicted: maxStampPtr(a.Contradicted, b.Contradicted),
		Verdict:      joinDecision(a.Verdict, b.Verdict, verdictStrength),
		Ext:          joinExt(a.Ext, b.Ext),
	}
}

// scanCounts reports whether the latest comparison by the code of the key
// still counts: the owner did not overrule it after seeing it.
func (k *KeyEntry) scanCounts() bool {
	return k.Person != nil && (k.Overruled == nil || *k.Person > *k.Overruled)
}

func (k *KeyEntry) maxStamp() Stamp {
	m := max(ptrStamp(k.Look), ptrStamp(k.Found), ptrStamp(k.Person), ptrStamp(k.Overruled), ptrStamp(k.Invite), ptrStamp(k.Contradicted), k.Verdict.stamp(), k.Ext.maxStamp())
	if k.Mail != nil {
		m = max(m, k.Mail.T)
	}
	return m
}

// Contact is the synchronised state of one address (SYNC.md 6.2).
type Contact struct {
	// Name is the name the owner gave the contact (text).
	Name *LWW
	// Relation is the owner's decision: contact or declined.
	Relation *Decision
	// Blocked is the latest time the owner blocked the address.
	Blocked *Stamp
	// Unblocked is the latest block the owner lifted after seeing it. The
	// address is blocked while Blocked is later than Unblocked, so a block
	// holds against every decision made without seeing it.
	Unblocked *Stamp
	// Keys are the identity keys known for the address, by fingerprint.
	Keys map[Fingerprint]*KeyEntry
	// AnswerToken is the token of the contact's own invitation, sent in the
	// owner's first letter to them (bytes; empty: none).
	AnswerToken *LWW
	Ext         Ext
}

func joinContact(a, b *Contact) *Contact {
	out := &Contact{
		Name:        joinLWW(a.Name, b.Name),
		Relation:    joinDecision(a.Relation, b.Relation, relationStrength),
		Blocked:     maxStampPtr(a.Blocked, b.Blocked),
		Unblocked:   maxStampPtr(a.Unblocked, b.Unblocked),
		AnswerToken: joinLWW(a.AnswerToken, b.AnswerToken),
		Ext:         joinExt(a.Ext, b.Ext),
	}
	if len(a.Keys)+len(b.Keys) > 0 {
		out.Keys = map[Fingerprint]*KeyEntry{}
		for fp, k := range a.Keys {
			out.Keys[fp] = k.clone()
		}
		for fp, k := range b.Keys {
			if cur, ok := out.Keys[fp]; ok {
				out.Keys[fp] = joinKey(cur, k)
			} else {
				out.Keys[fp] = k.clone()
			}
		}
	}
	return out
}

func (c *Contact) clone() *Contact { return joinContact(c, &Contact{}) }

// isBlocked reports whether the address is blocked: the latest block was
// not lifted by a decision that saw it.
func (c *Contact) isBlocked() bool {
	return c.Blocked != nil && (c.Unblocked == nil || *c.Blocked > *c.Unblocked)
}

func (c *Contact) maxStamp() Stamp {
	m := max(c.Relation.stamp(), ptrStamp(c.Blocked), ptrStamp(c.Unblocked), c.Ext.maxStamp())
	if c.Name != nil {
		m = max(m, c.Name.T)
	}
	if c.AnswerToken != nil {
		m = max(m, c.AnswerToken.T)
	}
	for _, k := range c.Keys {
		m = max(m, k.maxStamp())
	}
	return m
}

// Claim is the first answer to an invitation: who answered, with which key,
// in which letter.
type Claim struct {
	T       Stamp
	Address string
	Key     Fingerprint
	Via     EnvelopeID
}

func claimLess(a, b *Claim) bool {
	if a.T != b.T {
		return a.T < b.T
	}
	if c := bytes.Compare(textKey(a.Address), textKey(b.Address)); c != 0 {
		return c < 0
	}
	if c := bytes.Compare(a.Key[:], b.Key[:]); c != 0 {
		return c < 0
	}
	return bytes.Compare(a.Via[:], b.Via[:]) < 0
}

func (c *Claim) clone() *Claim {
	if c == nil {
		return nil
	}
	x := *c
	return &x
}

// Invitation is one of the owner's own invitation links (PROTOCOL.md 7.5),
// by its token (SYNC.md 6.5).
type Invitation struct {
	// Created is when the owner made the link.
	Created *Stamp
	// OldEmail is the old email address the link was sent to from Old Email.
	OldEmail *string
	// Claim is the first answer.
	Claim *Claim
	Ext   Ext
}

func joinInvitation(a, b *Invitation) *Invitation {
	out := &Invitation{
		Created: minStamp(a.Created, b.Created),
		Ext:     joinExt(a.Ext, b.Ext),
	}
	switch {
	case a.OldEmail != nil && b.OldEmail != nil:
		s := *a.OldEmail
		if bytes.Compare(textKey(*b.OldEmail), textKey(*a.OldEmail)) < 0 {
			s = *b.OldEmail
		}
		out.OldEmail = &s
	case a.OldEmail != nil:
		s := *a.OldEmail
		out.OldEmail = &s
	case b.OldEmail != nil:
		s := *b.OldEmail
		out.OldEmail = &s
	}
	switch {
	case a.Claim != nil && b.Claim != nil:
		if claimLess(b.Claim, a.Claim) {
			out.Claim = b.Claim.clone()
		} else {
			out.Claim = a.Claim.clone()
		}
	case a.Claim != nil:
		out.Claim = a.Claim.clone()
	case b.Claim != nil:
		out.Claim = b.Claim.clone()
	}
	return out
}

// answered tells whether the invitation has an answer that counts: the
// first one, at most InvitationWindow after the invitation was made.
func (i *Invitation) answered() bool {
	return i.Claim != nil && i.Created != nil && i.Claim.T <= *i.Created+InvitationWindow
}

func (i *Invitation) maxStamp() Stamp {
	m := max(ptrStamp(i.Created), i.Ext.maxStamp())
	if i.Claim != nil {
		m = max(m, i.Claim.T)
	}
	return m
}

// LetterHead is what never changes about a letter: the facts of its
// envelope and content. Raw is its deterministic encoding, which decides
// between two heads that differ (the smaller wins).
type LetterHead struct {
	Raw     []byte
	Type    string
	Content [32]byte
	Size    uint64
	From    string
	To      string
	Written uint64
	Sender  *Fingerprint
	Token   *Token
	Reason  string
	// Name is the writer's name a letter of type letter carried, valid
	// by PROTOCOL.md 7.1.1, or "".
	Name string
}

// Letter is the synchronised state of one letter (SYNC.md 6.1). A deleted
// letter is a tombstone: Deleted and nothing else.
type Letter struct {
	Deleted bool
	Head    *LetterHead
	// Received is when the first of the owner's devices stored the letter.
	// It comes with the head.
	Received *Stamp
	Opened   bool
	// Shown: a device of the owner showed the letter at its delivery
	// hour, so every other one shows it at once (SYNC.md 7.1).
	Shown         bool
	RevokedDevice bool
	EarlierCopy   bool
	// MayHaveArrived: a returned letter that may have reached the person
	// after all (an upload of it got no answer).
	MayHaveArrived bool
	Ext            Ext
}

func joinLetter(a, b *Letter) *Letter {
	if a.Deleted || b.Deleted {
		return &Letter{Deleted: true}
	}
	out := &Letter{
		Opened:         a.Opened || b.Opened,
		Shown:          a.Shown || b.Shown,
		RevokedDevice:  a.RevokedDevice || b.RevokedDevice,
		EarlierCopy:    a.EarlierCopy || b.EarlierCopy,
		MayHaveArrived: a.MayHaveArrived || b.MayHaveArrived,
		Received:       minStamp(a.Received, b.Received),
		Ext:            joinExt(a.Ext, b.Ext),
	}
	h := a.Head
	if h == nil || (b.Head != nil && bytes.Compare(b.Head.Raw, h.Raw) < 0) {
		h = b.Head
	}
	if h != nil {
		x := *h
		x.Raw = append([]byte(nil), h.Raw...)
		if h.Sender != nil {
			s := *h.Sender
			x.Sender = &s
		}
		if h.Token != nil {
			t := *h.Token
			x.Token = &t
		}
		out.Head = &x
	}
	return out
}

func (l *Letter) maxStamp() Stamp { return max(l.Ext.maxStamp(), ptrStamp(l.Received)) }

// Device is the synchronised state of one of the owner's devices.
type Device struct {
	Name *LWW
	Ext  Ext
}

func joinDevice(a, b *Device) *Device {
	return &Device{Name: joinLWW(a.Name, b.Name), Ext: joinExt(a.Ext, b.Ext)}
}

func (d *Device) maxStamp() Stamp {
	m := d.Ext.maxStamp()
	if d.Name != nil {
		m = max(m, d.Name.T)
	}
	return m
}

// Settings are the owner's settings that every device shares.
type Settings struct {
	// Schedule is the delivery hour (Schedule).
	Schedule *LWW
	// Name is the owner's own name for this address, which their letters
	// carry (SYNC.md 6.7); "" for none.
	Name *LWW
	Ext  Ext
}

func joinSettings(a, b *Settings) *Settings {
	return &Settings{Schedule: joinLWW(a.Schedule, b.Schedule), Name: joinLWW(a.Name, b.Name), Ext: joinExt(a.Ext, b.Ext)}
}

func (s *Settings) maxStamp() Stamp {
	m := s.Ext.maxStamp()
	if s.Schedule != nil {
		m = max(m, s.Schedule.T)
	}
	if s.Name != nil {
		m = max(m, s.Name.T)
	}
	return m
}

// OtherKey names an item of a kind this version does not know. ID is the
// deterministic encoding of its id.
type OtherKey struct {
	Kind string
	ID   string
}

// State is everything one device synchronises (SYNC.md 6).
type State struct {
	Contacts    map[string]*Contact
	Letters     map[EnvelopeID]*Letter
	Invitations map[Token]*Invitation
	Devices     map[DeviceID]*Device
	Settings    *Settings
	// Addresses are the owner's addresses, once they changed it.
	Addresses map[string]*OwnAddress
	// Others are items of kinds this version does not know: each field is
	// a last-writer-wins register, merged and carried on untouched.
	Others map[OtherKey]Ext
}

// NewState returns an empty state.
func NewState() *State {
	return &State{
		Contacts:    map[string]*Contact{},
		Letters:     map[EnvelopeID]*Letter{},
		Invitations: map[Token]*Invitation{},
		Devices:     map[DeviceID]*Device{},
		Addresses:   map[string]*OwnAddress{},
		Others:      map[OtherKey]Ext{},
	}
}

// Join merges two states. It is commutative, associative and idempotent,
// and it never changes its arguments.
func Join(a, b *State) *State {
	out := NewState()
	for k, v := range a.Contacts {
		out.Contacts[k] = v.clone()
	}
	for k, v := range b.Contacts {
		if cur, ok := out.Contacts[k]; ok {
			out.Contacts[k] = joinContact(cur, v)
		} else {
			out.Contacts[k] = v.clone()
		}
	}
	for k, v := range a.Letters {
		out.Letters[k] = joinLetter(v, &Letter{})
	}
	for k, v := range b.Letters {
		if cur, ok := out.Letters[k]; ok {
			out.Letters[k] = joinLetter(cur, v)
		} else {
			out.Letters[k] = joinLetter(v, &Letter{})
		}
	}
	for k, v := range a.Invitations {
		out.Invitations[k] = joinInvitation(v, &Invitation{})
	}
	for k, v := range b.Invitations {
		if cur, ok := out.Invitations[k]; ok {
			out.Invitations[k] = joinInvitation(cur, v)
		} else {
			out.Invitations[k] = joinInvitation(v, &Invitation{})
		}
	}
	for k, v := range a.Devices {
		out.Devices[k] = joinDevice(v, &Device{})
	}
	for k, v := range b.Devices {
		if cur, ok := out.Devices[k]; ok {
			out.Devices[k] = joinDevice(cur, v)
		} else {
			out.Devices[k] = joinDevice(v, &Device{})
		}
	}
	switch {
	case a.Settings != nil && b.Settings != nil:
		out.Settings = joinSettings(a.Settings, b.Settings)
	case a.Settings != nil:
		out.Settings = joinSettings(a.Settings, &Settings{})
	case b.Settings != nil:
		out.Settings = joinSettings(b.Settings, &Settings{})
	}
	for k, v := range a.Addresses {
		out.Addresses[k] = joinOwnAddress(v, &OwnAddress{})
	}
	for k, v := range b.Addresses {
		if cur, ok := out.Addresses[k]; ok {
			out.Addresses[k] = joinOwnAddress(cur, v)
		} else {
			out.Addresses[k] = joinOwnAddress(v, &OwnAddress{})
		}
	}
	for k, v := range a.Others {
		out.Others[k] = joinExt(v, nil)
	}
	for k, v := range b.Others {
		out.Others[k] = joinExt(out.Others[k], v)
	}
	return out
}

// Clone returns a deep copy.
func (s *State) Clone() *State { return Join(s, NewState()) }

// MaxStamp is the latest stamp anywhere in the state: every stamp a device
// merges moves its hybrid logical clock at least this far (SYNC.md 5.1).
// A letter's "written" is in seconds, set by its sender, and left out.
func (s *State) MaxStamp() Stamp {
	var m Stamp
	for _, c := range s.Contacts {
		m = max(m, c.maxStamp())
	}
	for _, l := range s.Letters {
		m = max(m, l.maxStamp())
	}
	for _, i := range s.Invitations {
		m = max(m, i.maxStamp())
	}
	for _, d := range s.Devices {
		m = max(m, d.maxStamp())
	}
	if s.Settings != nil {
		m = max(m, s.Settings.maxStamp())
	}
	for _, o := range s.Addresses {
		m = max(m, o.maxStamp())
	}
	for _, o := range s.Others {
		m = max(m, o.maxStamp())
	}
	return m
}
