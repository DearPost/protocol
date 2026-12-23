package devicesync

import (
	"bytes"
	"encoding/hex"
	"slices"
	"sort"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/fxamacker/cbor/v2"
)

// Key statuses in a view.
const (
	StatusCurrent = "current"
	StatusPending = "pending"
	StatusRetired = "retired"
	StatusRefused = "refused"
)

// Letter sections in a view.
const (
	SectionMailbox  = "mailbox"
	SectionRequests = "requests"
	SectionOldEmail = "old-email"
	SectionReturned = "returned"
	SectionHidden   = "hidden"
)

// ContactView is what a device shows and acts on for one contact
// (SYNC.md 7.2). Fingerprints are lowercase hex.
type ContactView struct {
	// Address is where letters to the contact go now.
	Address string `json:"address"`
	// FormerAddresses are the contact's other addresses, in text order
	// (SYNC.md 6.8).
	FormerAddresses []string `json:"former_addresses"`

	Name     string `json:"name"`
	Relation string `json:"relation"`
	// Current is the key letters are sealed to and trusted from; empty: none.
	Current string `json:"current"`
	// Awaiting: the current key is known only by its fingerprint (a QR code
	// or an invitation); no letter or lookup has shown the key yet.
	Awaiting bool `json:"awaiting"`
	// Verified: the current key was compared by the code.
	Verified bool `json:"verified"`
	// InvitationMatched: an invitation vouches for the current key.
	InvitationMatched bool `json:"invitation_matched"`
	// Pending are keys that wait for the owner's decision.
	Pending []string `json:"pending"`
	// Warning is shown while any key waits.
	Warning bool `json:"warning"`
	// Keys is the status of every key the view knows.
	Keys map[string]string `json:"keys"`
	// FormerEmail is the old email address an invitation linked to this contact.
	FormerEmail string `json:"former_email"`
}

// LetterView is where a device shows a letter (SYNC.md 7.3).
type LetterView struct {
	ID      string `json:"id"`
	Section string `json:"section"`
	Opened  bool   `json:"opened"`
	// Warning: the letter is not signed by a key the owner trusts, or by a
	// device its sender revoked.
	Warning bool `json:"warning"`
	// Forged: a letter of type letter whose head names no sender, because
	// the device that opened it found it forged (SYNC.md 6.1). It shows in
	// Requests with a warning, and the owner can only delete it.
	Forged bool `json:"forged,omitempty"`
	// Photos: the letter's photos are shown.
	Photos bool `json:"photos"`
	// EarlierCopy: a returned letter whose earlier copy may have reached
	// a key the owner replaced.
	EarlierCopy bool `json:"earlier_copy"`
	// MayHaveArrived: a returned letter that may have reached the person
	// after all.
	MayHaveArrived bool `json:"may_have_arrived"`
}

// DeviceView is one of the owner's devices.
type DeviceView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// View is everything a device derives from a state.
type View struct {
	Contacts []ContactView `json:"contacts"`
	Letters  []LetterView  `json:"letters"`
	Devices  []DeviceView  `json:"devices"`
	// Schedule is the owner's choice of the delivery hour, or nil: the
	// device uses DefaultSchedule.
	Schedule *Schedule `json:"schedule"`
	// OwnName is the name the owner's letters from this address carry, or
	// "": none, or one that breaks the rules of PROTOCOL.md 7.1.1.
	OwnName string `json:"own_name,omitempty"`
	// OwnAddresses are the owner's addresses, the present one first, if
	// the owner ever changed the address (SYNC.md 6.9).
	OwnAddresses []string `json:"own_addresses"`
}

// Visible tells whether a letter may be shown on this device now: it is
// past this device's delivery hour for it (SYNC.md 7.1). Nil means every
// letter is visible.
type Visible func(EnvelopeID) bool

func textOf(l *LWW) string {
	if l == nil {
		return ""
	}
	var s string
	if err := cbor.Unmarshal(l.V, &s); err != nil {
		return ""
	}
	return s
}

// Filter leaves out what a letter caused while that letter may not be
// shown yet on this device: the letter itself, a key first seen in it,
// and an invitation answer it carried. Decisions of the owner and
// observations by the owner's own actions are never left out. A deleted
// letter shows nothing, and what it caused is not left out: deleting
// letters never makes a key the owner saw unseen.
func (s *State) Filter(vis Visible) *State {
	out := s.Clone()
	if vis == nil {
		return out
	}
	shown := func(id EnvelopeID) bool {
		l := s.Letters[id]
		return vis(id) || l != nil && l.Deleted
	}
	for id := range out.Letters {
		if !vis(id) {
			delete(out.Letters, id)
		}
	}
	// A key is also seen when a letter it signed is visible, even if the
	// first letter that showed it is not.
	signed := map[string]map[Fingerprint]bool{}
	for _, l := range out.Letters {
		if l.Deleted || l.Head == nil || l.Head.Type != TypeLetter || l.Head.Sender == nil {
			continue
		}
		if signed[l.Head.From] == nil {
			signed[l.Head.From] = map[Fingerprint]bool{}
		}
		signed[l.Head.From][*l.Head.Sender] = true
	}
	for addr, c := range out.Contacts {
		for fp, k := range c.Keys {
			if k.Mail != nil && !shown(k.Mail.Via) && !signed[addr][fp] {
				k.Mail = nil
			}
			if k.Mail == nil && k.Look == nil && k.Found == nil && k.Person == nil && k.Invite == nil && k.Contradicted == nil && k.Verdict == nil && len(k.Ext) == 0 {
				delete(c.Keys, fp)
			}
		}
	}
	for _, inv := range out.Invitations {
		if inv.Claim != nil && !shown(inv.Claim.Via) {
			inv.Claim = nil
		}
	}
	return out
}

// settleBeforeScan decides the keys the latest comparison by the code
// settled, as the owner's devices showed them just before it: a key the
// owner trusted or retired is retired, every other key is refused.
func settleBeforeScan(infos map[Fingerprint]*keyInfo, scanAt Stamp) {
	for _, k := range infos {
		if k.status != "settled" {
			continue
		}
		switch k.verdict {
		case VerdictRetire:
			k.status, k.retiredAt = StatusRetired, k.rank
		case VerdictAccept:
			k.status, k.retiredAt = StatusRetired, scanAt
		default:
			k.status = StatusRefused
		}
	}
}

// bestPositive is the current key among positive keys: a key compared by
// the code first, then a key someone vouched for, then the later
// decision, then the larger fingerprint.
func bestPositive(positives []*keyInfo) *keyInfo {
	best := positives[0]
	for _, k := range positives[1:] {
		if k.entry.scanCounts() != best.entry.scanCounts() {
			if k.entry.scanCounts() {
				best = k
			}
			continue
		}
		if k.vouched != best.vouched {
			if k.vouched {
				best = k
			}
			continue
		}
		if k.rank > best.rank || (k.rank == best.rank && bytes.Compare(k.fp[:], best.fp[:]) > 0) {
			best = k
		}
	}
	return best
}

// firstUse is the key trusted on first use among keys nobody decided
// about: the one seen first, then the smaller fingerprint.
func firstUse(unvetted []*keyInfo) *keyInfo {
	var best *keyInfo
	for _, k := range unvetted {
		if best == nil || k.first < best.first || (k.first == best.first && bytes.Compare(k.fp[:], best.fp[:]) < 0) {
			best = k
		}
	}
	return best
}

type keyInfo struct {
	fp       Fingerprint
	entry    *KeyEntry
	verdict  string // the owner's decision, "" if none
	rank     Stamp  // its stamp
	vouched  bool
	invited  bool
	observed bool
	first    Stamp
	activity Stamp
	// doubted: a code or a link named another key for the address after
	// the owner's last decision about this key and its last comparison by
	// the code (SYNC.md 7.2).
	doubted bool
	status  string // "positive", "unvetted", "doubted", retired, refused, "" (no status)
	// retiredAt: letters of a retired key received later than this are
	// not trusted.
	retiredAt Stamp
	// before is the status of a doubted key apart from the doubt:
	// "positive" or "unvetted".
	before string
}

// validClaims are the answers to the owner's invitations that vouch for
// a contact: the first answer to each, within InvitationWindow of it.
func validClaims(s *State, addrs []string) []*Invitation {
	var toks []Token
	for tok, inv := range s.Invitations {
		if inv.answered() && slices.Contains(addrs, inv.Claim.Address) {
			toks = append(toks, tok)
		}
	}
	// Earliest answer first; equal answers by token.
	sort.Slice(toks, func(i, j int) bool {
		a, b := s.Invitations[toks[i]].Claim, s.Invitations[toks[j]].Claim
		if claimLess(a, b) || claimLess(b, a) {
			return claimLess(a, b)
		}
		return bytes.Compare(toks[i][:], toks[j][:]) < 0
	})
	out := make([]*Invitation, len(toks))
	for i, tok := range toks {
		out[i] = s.Invitations[tok]
	}
	return out
}

// analysis is the derivation of one contact, kept for the invariant checks.
type analysis struct {
	view     ContactView
	statuses map[Fingerprint]string
	// retiredAt is, for each retired key, when it stopped being trusted.
	retiredAt map[Fingerprint]Stamp
	present   bool
	infos     map[Fingerprint]*keyInfo
	who       *person
	current   *keyInfo
	// undoubted is the current key apart from doubts: the one step 8 of
	// SYNC.md 7.2 picks with each doubted key at its status before the
	// doubt.
	undoubted *keyInfo
	pending   []*keyInfo
	// relation is the owner's relation with the contact apart from a
	// block: none, contact or declined.
	relation string
	blocked  bool
	// blockedAt is when the block of a blocked contact was made: the
	// letters it received before stay where they were (SYNC.md 7.3).
	blockedAt Stamp
	// keys are the keys of a blocked contact (SYNC.md 6.8).
	keys map[Fingerprint]bool
	// byKeys: the contact is blocked only because blocked keys signed all
	// its letters; blockedBy are the addresses whose blocks those are.
	byKeys    bool
	blockedBy []string
	scanAt    Stamp
}

// trusts reports whether a letter signed by fp and received at received
// is trusted: fp is the current key, or a retired key and the letter came
// before the key was retired, or a doubted key that is the current key
// apart from doubts and the letter came no later than the doubt.
func (a *analysis) trusts(fp Fingerprint, received Stamp) bool {
	switch a.statuses[fp] {
	case StatusCurrent:
		return true
	case StatusRetired:
		return received <= a.retiredAt[fp]
	case StatusPending:
		k := a.undoubted
		return k != nil && k.fp == fp && k.status == "doubted" && received <= *k.entry.Contradicted
	}
	return false
}

// seenKeys are the keys the owner trusted as this contact's and that were
// seen: letters they sign come from this person.
func (a *analysis) seenKeys() []Fingerprint {
	var out []Fingerprint
	for fp, st := range a.statuses {
		if (st == StatusCurrent || st == StatusRetired) && a.infos[fp].observed {
			out = append(out, fp)
		}
	}
	return out
}

// analyze derives one contact from a filtered state. p are the people of
// that state.
func analyze(s *State, p *people, who *person) *analysis {
	c, blocked, blockedAt := who.facts(s)
	claims := validClaims(s, who.addrs)
	v := ContactView{FormerAddresses: []string{}, Name: textOf(c.Name), Keys: map[string]string{}, Pending: []string{}}

	// An answer to an invitation makes the address a contact as of the
	// invitation's creation, so a later decision of the owner wins. It
	// never lifts a block, which is kept apart from the relation.
	relation := c.Relation
	for _, inv := range claims {
		relation = joinDecision(relation, &Decision{T: *inv.Created, V: RelationContact}, relationStrength)
		if v.FormerEmail == "" && inv.OldEmail != nil {
			v.FormerEmail = *inv.OldEmail
		}
	}
	apart := RelationNone
	if relation != nil {
		apart = relation.V
	}
	v.Relation = apart
	if blocked {
		v.Relation = RelationBlocked
	}

	infos := map[Fingerprint]*keyInfo{}
	info := func(fp Fingerprint) *keyInfo {
		if k, ok := infos[fp]; ok {
			return k
		}
		k := &keyInfo{fp: fp, entry: &KeyEntry{}}
		if e, ok := c.Keys[fp]; ok {
			k.entry = e
		}
		infos[fp] = k
		return k
	}
	for fp := range c.Keys {
		info(fp)
	}
	derived := map[Fingerprint]*Decision{}
	claimAt := map[Fingerprint]Stamp{}
	claimFirst := map[Fingerprint]Stamp{}
	for _, inv := range claims {
		k := info(inv.Claim.Key)
		k.vouched, k.invited, k.observed = true, true, true
		derived[k.fp] = joinDecision(derived[k.fp], &Decision{T: *inv.Created, V: VerdictAccept}, verdictStrength)
		claimAt[k.fp] = max(claimAt[k.fp], inv.Claim.T, *inv.Created)
		if t, ok := claimFirst[k.fp]; !ok || inv.Claim.T < t {
			claimFirst[k.fp] = inv.Claim.T
		}
	}

	// The latest comparison by the code settles everything that happened
	// before it, also when the owner later overruled it.
	var scanAt Stamp
	for _, k := range infos {
		if p := k.entry.Person; p != nil {
			scanAt = max(scanAt, *p)
		}
	}

	for fp, k := range infos {
		e := k.entry
		verdict := joinDecision(joinDecision(e.Verdict, derived[fp], verdictStrength), who.outside[fp], verdictStrength)
		k.verdict, k.rank = verdict.value(), verdict.stamp()
		if e.scanCounts() || e.Invite != nil {
			k.vouched = true
		}
		if e.Invite != nil {
			k.invited = true
		}
		// First observation: the earliest letter, lookup or answer.
		k.observed = false
		if t, ok := claimFirst[fp]; ok {
			k.observed, k.first = true, t
		}
		if e.Mail != nil && (!k.observed || e.Mail.T < k.first) {
			k.observed, k.first = true, e.Mail.T
		}
		if e.Look != nil && (!k.observed || *e.Look < k.first) {
			k.observed, k.first = true, *e.Look
		}
		k.activity = max(k.first, ptrStamp(e.Person), ptrStamp(e.Invite), claimAt[fp])
		if k.verdict == VerdictAccept {
			// Refusing or retiring a key is no sign of it: it must not
			// bring back an earlier comparison the owner's decision missed.
			k.activity = max(k.activity, k.rank)
		}
		if e.Mail != nil {
			k.activity = max(k.activity, e.Mail.T)
		}
		if e.Look != nil {
			k.activity = max(k.activity, *e.Look)
		}
		// A code or a link that named another key after every decision
		// about this one and every comparison of it. It is not activity:
		// a later comparison of another key settles the key as before.
		k.doubted = e.Contradicted != nil && *e.Contradicted > k.rank && *e.Contradicted > ptrStamp(e.Person)

		switch {
		case k.activity < scanAt:
			// The compared key's activity is never before the comparison.
			k.status = "settled"
		case e.scanCounts():
			// A comparison by the code the owner has not overruled keeps the
			// key, whatever was decided without seeing it.
			k.status = "positive"
		case k.verdict == VerdictAccept:
			k.status = "positive"
		case k.verdict == VerdictRetire:
			k.status, k.retiredAt = StatusRetired, k.rank
		case k.verdict == VerdictRefuse:
			k.status = StatusRefused
		case k.observed:
			k.status = "unvetted"
		}
		if k.doubted && (k.status == "positive" || k.status == "unvetted") {
			// It is never current and waits for the owner's decision.
			// A key the owner refused or moved away from stays so.
			k.status, k.before = "doubted", k.status
		}
	}

	settleBeforeScan(infos, scanAt)

	var positives, unvetted, doubted []*keyInfo
	for _, k := range infos {
		switch k.status {
		case "positive":
			positives = append(positives, k)
		case "unvetted":
			unvetted = append(unvetted, k)
		case "doubted":
			doubted = append(doubted, k)
		}
	}
	byFP := func(list []*keyInfo) {
		sort.Slice(list, func(i, j int) bool { return bytes.Compare(list[i].fp[:], list[j].fp[:]) < 0 })
	}
	byFP(positives)
	byFP(unvetted)

	// The current key apart from doubts: step 8 with each doubted key at
	// its status without the doubt. It keeps the letters it signed that
	// came no later than its doubt.
	var undoubted *keyInfo
	pos, unv := slices.Clone(positives), slices.Clone(unvetted)
	for _, k := range doubted {
		if k.before == "positive" {
			pos = append(pos, k)
		} else {
			unv = append(unv, k)
		}
	}
	if len(pos) > 0 {
		undoubted = bestPositive(pos)
	} else {
		undoubted = firstUse(unv)
	}

	var current *keyInfo
	var pending []*keyInfo
	if len(positives) > 0 {
		current = bestPositive(positives)
		for _, k := range positives {
			if k != current {
				pending = append(pending, k)
			}
		}
		pending = append(pending, unvetted...)
	} else {
		// Trust on first use: the key seen first, unless it is doubted.
		// A key seen after a doubt is never the first, so a post office
		// that substitutes keys gains nothing by signing with a fresh one.
		if undoubted != nil && undoubted.status != "doubted" {
			current = undoubted
		}
		for _, k := range unvetted {
			if k != current {
				pending = append(pending, k)
			}
		}
	}
	// A doubted key is never current, and it waits: with no other key, the
	// contact has no current key and awaits the owner's decision.
	pending = append(pending, doubted...)
	byFP(pending)

	statuses := map[Fingerprint]string{}
	retiredAt := map[Fingerprint]Stamp{}
	for fp, k := range infos {
		switch {
		case k == current:
			statuses[fp] = StatusCurrent
		case k.status == StatusRetired || k.status == StatusRefused:
			statuses[fp] = k.status
			if k.status == StatusRetired {
				retiredAt[fp] = k.retiredAt
			}
		}
	}
	for _, k := range pending {
		statuses[k.fp] = StatusPending
	}
	for fp, st := range statuses {
		v.Keys[hex.EncodeToString(fp[:])] = st
	}
	for _, k := range pending {
		v.Pending = append(v.Pending, hex.EncodeToString(k.fp[:]))
	}
	v.Warning = len(pending) > 0
	var currentKey *Fingerprint
	if current != nil {
		currentKey = &current.fp
		v.Current = hex.EncodeToString(current.fp[:])
		v.Awaiting = !current.observed
		v.Verified = current.entry.scanCounts()
		v.InvitationMatched = current.invited
	}
	v.Address = p.present(who, currentKey, statuses)
	for _, a := range who.addrs {
		if a != v.Address {
			v.FormerAddresses = append(v.FormerAddresses, a)
		}
	}
	sort.Strings(v.FormerAddresses)
	present := len(statuses) > 0 || relation != nil || c.Blocked != nil || c.Name != nil || c.AnswerToken != nil
	return &analysis{view: v, statuses: statuses, retiredAt: retiredAt, present: present, infos: infos, who: who, current: current, undoubted: undoubted, pending: pending,
		relation: apart, blocked: blocked, blockedAt: blockedAt, scanAt: scanAt}
}

// mailKeys are the keys that signed a letter from any of the addresses.
func mailKeys(s *State, addrs []string) map[Fingerprint]bool {
	out := map[Fingerprint]bool{}
	for _, x := range addrs {
		if c := s.Contacts[x]; c != nil {
			for fp, k := range c.Keys {
				if k.Mail != nil {
					out[fp] = true
				}
			}
		}
	}
	return out
}

// analyze derives every contact, by each of its addresses, and the blocked
// keys (SYNC.md 6.8).
func (p *people) analyze(s *State) map[string]*analysis {
	out := map[string]*analysis{}
	var homes []*analysis
	for addr, who := range p.contacts {
		if out[addr] != nil {
			continue
		}
		a := analyze(s, p, who)
		homes = append(homes, a)
		for _, x := range who.addrs {
			out[x] = a
		}
	}
	// The keys of a blocked contact: each it trusts that a letter, a lookup
	// or an answer showed, and each that signed a letter from one of its
	// addresses, whatever the owner decided about it later.
	p.blockedKeys = map[Fingerprint]bool{}
	var blocked []*analysis
	for _, a := range homes {
		if !a.blocked {
			continue
		}
		a.keys = mailKeys(s, a.who.addrs)
		for _, fp := range a.seenKeys() {
			a.keys[fp] = true
		}
		for fp := range a.keys {
			p.blockedKeys[fp] = true
		}
		blocked = append(blocked, a)
	}
	// A contact without a current key whose letters blocked keys signed,
	// all of them, is blocked too: refusing the key of a blocked person
	// does not unblock the addresses it wrote from. Its block is the
	// earliest of the blocks that block it.
	for _, a := range homes {
		mail := mailKeys(s, a.who.addrs)
		if a.blocked || a.current != nil || len(mail) == 0 {
			continue
		}
		all := true
		for fp := range mail {
			all = all && p.blockedKeys[fp]
		}
		if !all {
			continue
		}
		a.blocked, a.byKeys, a.view.Relation = true, true, RelationBlocked
		for _, b := range blocked {
			for fp := range mail {
				if b.keys[fp] {
					if a.blockedBy == nil || b.blockedAt < a.blockedAt {
						a.blockedAt = b.blockedAt
					}
					a.blockedBy = append(a.blockedBy, b.who.addrs...)
					break
				}
			}
		}
		slices.Sort(a.blockedBy)
	}
	return out
}

// placed is where a letter goes, and whose it is (SYNC.md 7.3).
type placed struct {
	view LetterView
	// base is the section the letter would be in if nobody were blocked;
	// "" for a letter of a type the device does not know.
	base string
	// from is the contact of the letter's address, nil if there is none.
	from *analysis
	// trusted: a letter signed by a key that the contact of its address
	// trusts for it.
	trusted bool
}

// of reports whether the letter is a letter of the contact a, as a block
// of a sees it (SYNC.md 7.3): it comes from one of a's addresses, or it
// is a letter signed by one of the keys of a blocked a and the contact
// of its address does not trust it. A returned letter is the owner's.
func (pl *placed) of(l *Letter, a *analysis) bool {
	switch l.Head.Type {
	case TypeOldEmail:
		return pl.from == a
	case TypeLetter:
		return pl.from == a || !pl.trusted && l.Head.Sender != nil && a.keys[*l.Head.Sender]
	}
	return false
}

// placeLetter derives where a letter goes: its section if nobody were blocked,
// and then the blocks. A letter of a blocked contact shows only if it
// would be in the Mailbox or Old Email and it was received before the
// block; a letter signed by a blocked key that the contact of its address
// does not trust never shows.
func placeLetter(l *Letter, analyses map[string]*analysis, blockedKeys map[Fingerprint]bool) placed {
	out := placed{view: LetterView{Opened: l.Opened, EarlierCopy: l.EarlierCopy, MayHaveArrived: l.MayHaveArrived}}
	out.from = analyses[l.Head.From]
	var block *analysis
	switch l.Head.Type {
	case TypeOldEmail:
		out.base = SectionOldEmail
		if out.from != nil && out.from.blocked {
			block = out.from
		}
	case TypeReturned:
		out.base, out.view.Photos = SectionReturned, true
	case TypeLetter:
		a := out.from
		out.view.Forged = l.Head.Sender == nil
		out.trusted = a != nil && l.Head.Sender != nil && !l.RevokedDevice && a.trusts(*l.Head.Sender, ptrStamp(l.Received))
		if out.trusted && a.relation == RelationContact {
			out.base, out.view.Photos = SectionMailbox, true
		} else {
			out.base, out.view.Warning = SectionRequests, !out.trusted
		}
		if a != nil && a.blocked {
			block = a
		} else if !out.trusted && l.Head.Sender != nil && blockedKeys[*l.Head.Sender] {
			// A block holds for the person, whatever address they
			// write from. Another contact's trusted letters are not
			// touched: a thief's blocked address hides no letter the
			// person wrote with the same key before.
			out.view.Section, out.view.Photos, out.view.Warning, out.view.Forged = SectionHidden, false, false, false
			return out
		}
	default:
		out.view.Section = SectionHidden
		return out
	}
	out.view.Section = out.base
	if block != nil && !((out.base == SectionMailbox || out.base == SectionOldEmail) && *l.Received < block.blockedAt) {
		out.view.Section, out.view.Photos, out.view.Warning, out.view.Forged = SectionHidden, false, false, false
	}
	return out
}

// ViewOf derives what a device shows and acts on from a state, leaving out
// what letters that may not be shown yet caused (SYNC.md 7).
func ViewOf(state *State, vis Visible) View {
	s := state.Filter(vis)
	out := View{Contacts: []ContactView{}, Letters: []LetterView{}, Devices: []DeviceView{}}
	people := peopleOf(s)
	analyses := people.analyze(s)
	blockedKeys := people.blockedKeys
	for addr, a := range analyses {
		if a.present && addr == a.who.home() {
			out.Contacts = append(out.Contacts, a.view)
		}
	}
	sort.Slice(out.Contacts, func(i, j int) bool { return out.Contacts[i].Address < out.Contacts[j].Address })

	for id, l := range s.Letters {
		if l.Deleted || l.Head == nil {
			continue
		}
		lv := placeLetter(l, analyses, blockedKeys).view
		lv.ID = hex.EncodeToString(id[:])
		out.Letters = append(out.Letters, lv)
	}
	sort.Slice(out.Letters, func(i, j int) bool { return out.Letters[i].ID < out.Letters[j].ID })

	for id, d := range s.Devices {
		out.Devices = append(out.Devices, DeviceView{ID: hex.EncodeToString(id[:]), Name: textOf(d.Name)})
	}
	sort.Slice(out.Devices, func(i, j int) bool { return out.Devices[i].ID < out.Devices[j].ID })
	if s.Settings != nil && s.Settings.Schedule != nil {
		if sch, err := ParseSchedule(s.Settings.Schedule.V); err == nil {
			out.Schedule = &sch
		}
	}
	if s.Settings != nil {
		if name := textOf(s.Settings.Name); dearpost.ValidWriterName(name) {
			out.OwnName = name
		}
	}
	out.OwnAddresses = ownAddresses(s)
	return out
}

// Contact returns the contact with the address, its present one or a
// former one, or false if there is none.
func (v View) Contact(address string) (ContactView, bool) {
	for _, c := range v.Contacts {
		if c.Address == address || slices.Contains(c.FormerAddresses, address) {
			return c, true
		}
	}
	return ContactView{}, false
}

// Letter returns the view of one letter, or false if it is not shown.
func (v View) Letter(id EnvelopeID) (LetterView, bool) {
	h := hex.EncodeToString(id[:])
	for _, l := range v.Letters {
		if l.ID == h {
			return l, true
		}
	}
	return LetterView{}, false
}
