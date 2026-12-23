package devicesync

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"sort"
	"testing"
)

const (
	simBase = Stamp(1_800_000_000_000) // 2027-01-15
	year    = Stamp(365 * 24 * 3600 * 1000)
)

// event is an owner's decision, tracked to check that a decision made
// after seeing another one wins over it on every device.
type event struct {
	id    int
	kind  string // rel, block, key, name, devname, sched
	addr  string // "*": an invitation, which may decide for any address
	value string
	fp    Fingerprint
	token Token
	owner bool // false: made by an invitation
	over  map[int]bool
	// For block decisions: a block's own stamp, or the latest block the
	// lifting device held.
	block Stamp
}

// The owner's decisions about the relation with a contact (SYNC.md 6.6),
// as the simulations make them.
const (
	opBlockAndDelete = "block-and-delete"
	opUnblock        = "unblock"
	// liftsBlocks is the value of a block event that lifts blocks: an
	// unblock or an acceptance.
	liftsBlocks = "lift"
)

var relationOps = []string{RelationContact, RelationDeclined, RelationBlocked, opBlockAndDelete, opUnblock}

// placements are where letters go on d, as d derives it from everything
// it holds, with the letters it holds for the delivery hour, and the
// contacts whose letters a decision about addr deletes.
func placements(d *Replica, addr string, letters map[EnvelopeID]*Letter) (map[EnvelopeID]placed, []*analysis) {
	p, analyses, targets := d.deletionTargets(addr)
	out := map[EnvelopeID]placed{}
	for id, l := range letters {
		out[id] = placeLetter(l, analyses, p.blockedKeys)
	}
	return out, targets
}

// apart is the relation with the contact of addr apart from a block, as
// the device shows it.
func apart(d *Replica, addr string) string { return apartOf(d.State.Filter(d.visible()), addr) }

func apartOf(s *State, addr string) string {
	if a := peopleOf(s).analyze(s)[addr]; a != nil {
		return a.relation
	}
	return RelationNone
}

// deletes tells whether a decision op about the contacts in targets
// deletes the letter (SYNC.md 6.6): a block every letter of the person in
// Requests, a block and delete every letter of the person, a decline every
// request from the contact's addresses.
func deletes(op string, pl placed, l *Letter, targets []*analysis) bool {
	for _, a := range targets {
		switch {
		case op == opBlockAndDelete && pl.of(l, a),
			op == RelationBlocked && pl.of(l, a) && pl.base == SectionRequests,
			op == RelationDeclined && l.Head.Type == TypeLetter && pl.from == a && pl.base == SectionRequests:
			return true
		}
	}
	return false
}

// relate is the owner's decision op about the contact of addr on d, at
// now: one of relationOps. It checks at once what the decision did on d,
// and returns the events it makes: a "rel" event for an acceptance or a
// decline, a "block" event for a block or for what lifts blocks, which
// holds the block it made or the latest block d held at addrs. name names
// the contact in the events.
func (s *sim) relate(d *simDevice, now Stamp, addr, op, name string, addrs []string) []*event {
	held := func() (t Stamp) {
		for _, a := range addrs {
			if c := d.State.Contacts[a]; c != nil {
				t = max(t, ptrStamp(c.Blocked))
			}
		}
		return t
	}
	shown := d.View()
	cvBefore, known := shown.Contact(addr)
	relBefore := apart(d.Replica, addr)
	// A decline deletes what was in Requests before it.
	letters := map[EnvelopeID]*Letter{}
	for id, l := range d.State.Letters {
		if !l.Deleted && l.Head != nil {
			c := *l
			letters[id] = &c
		}
	}
	before, targets := placements(d.Replica, addr, letters)
	// A block deletes what is in Requests once the block is written and
	// the person's keys are known as blocked.
	blocked, blockedTargets := before, targets
	if op == RelationBlocked || op == opBlockAndDelete {
		c := &Replica{State: d.State.Clone(), HLC: d.HLC, Hidden: maps.Clone(d.Hidden), Arrived: maps.Clone(d.Arrived)}
		c.writeBlock(now, addr)
		blocked, blockedTargets = placements(c, addr, letters)
	}
	var out []*event
	switch op {
	case RelationContact, RelationDeclined:
		out = append(out, &event{kind: "rel", addr: name, value: op, owner: true})
		if op == RelationContact {
			out = append(out, &event{kind: "block", addr: name, value: liftsBlocks, owner: true, block: held()})
		}
		d.SetRelation(now, addr, op)
	case RelationBlocked, opBlockAndDelete:
		if op == RelationBlocked {
			d.Block(now, addr)
		} else {
			d.BlockAndDelete(now, addr)
		}
		out = append(out, &event{kind: "block", addr: name, value: RelationBlocked, owner: true, block: held()})
	case opUnblock:
		out = append(out, &event{kind: "block", addr: name, value: liftsBlocks, owner: true, block: held()})
		d.Unblock(now, addr)
	}
	view := d.View()
	for id, was := range before {
		l := letters[id]
		judged, by := blocked[id], blockedTargets
		// The decision deletes what it deletes, and nothing else.
		gone := d.State.Letters[id].Deleted
		if want := deletes(op, judged, l, by); gone != want {
			s.fail("%s: letter %x deleted %v, want %v", op, id[:2], gone, want)
		}
		// What is in the Mailbox or Old Email stays there, but for the
		// letters of a contact the owner declines.
		lv, ok := shown.Letter(id)
		if !ok || gone || lv.Section != SectionMailbox && lv.Section != SectionOldEmail || op == RelationDeclined && was.from != nil && slices.Contains(targets, was.from) {
			continue
		}
		if now, ok := view.Letter(id); !ok || now.Section != lv.Section {
			s.fail("%s moved letter %x from %s to %q", op, id[:2], lv.Section, now.Section)
		}
	}
	cv, _ := view.Contact(addr)
	want := ""
	switch op {
	case RelationBlocked, opBlockAndDelete:
		want = RelationBlocked
	case RelationContact:
		want = RelationContact
	case RelationDeclined:
		// Declining lifts no block.
		want = RelationDeclined
		if known && cvBefore.Relation == RelationBlocked {
			want = RelationBlocked
		}
	case opUnblock:
		// Unblocking leaves the relation as it was.
		if known {
			want = relBefore
		}
	}
	if want != "" && cv.Relation != want {
		s.fail("%s: relation %s, want %s", op, cv.Relation, want)
	}
	return out
}

type simDevice struct {
	*Replica
	offset Stamp
	neg    bool
	known  map[int]bool
}

type sim struct {
	t       *testing.T
	r       *rand.Rand
	now     Stamp
	devs    []*simDevice
	events  []*event
	nextEnv int
	log     []string
}

func (s *sim) clock(d *simDevice) Stamp {
	if d.neg {
		return s.now - d.offset
	}
	return s.now + d.offset
}

func (s *sim) decide(d *simDevice, e *event) {
	e.id = len(s.events)
	e.over = map[int]bool{}
	if e.owner {
		for id := range d.known {
			x := s.events[id]
			if x.kind == e.kind && (x.addr == e.addr || x.addr == "*") {
				e.over[id] = true
			}
		}
	}
	s.events = append(s.events, e)
	d.known[e.id] = true
}

func (s *sim) logf(format string, args ...any) {
	s.log = append(s.log, fmt.Sprintf(format, args...))
}

func (s *sim) fail(format string, args ...any) {
	s.t.Helper()
	tail := s.log
	if len(tail) > 60 {
		tail = tail[len(tail)-60:]
	}
	for _, l := range tail {
		s.t.Log(l)
	}
	s.t.Fatalf(format, args...)
}

// sync merges everything from a into b. b learns every decision a knew.
func (s *sim) sync(a, b *simDevice, partial bool) {
	in := a.State
	if partial {
		in = NewState()
		for _, it := range EncodeItems(a.State) {
			if s.r.IntN(2) == 0 {
				one, err := DecodeItem(it)
				if err != nil {
					s.fail("decode item: %v", err)
				}
				in = Join(in, one)
			}
		}
	} else {
		back, err := DecodeState(EncodeState(in))
		if err != nil {
			s.fail("decode state: %v", err)
		}
		in = back
		for id := range a.known {
			b.known[id] = true
		}
	}
	b.SyncFrom(in)
}

func (s *sim) fpIn(view ContactView) (Fingerprint, bool) {
	var list []string
	for k := range view.Keys {
		list = append(list, k)
	}
	if len(list) == 0 {
		return Fingerprint{}, false
	}
	sort.Strings(list)
	b, _ := hex.DecodeString(pick(s.r, list))
	var fp Fingerprint
	copy(fp[:], b)
	return fp, true
}

// simKey is one of the keys seen for an address. Two addresses never have
// the same key here: people who change the address are in move_test.go.
func simKey(addr string, i int) Fingerprint {
	return sha256.Sum256([]byte(fmt.Sprintf("%s key %d", addr, i)))
}

func (s *sim) step() {
	r := s.r
	s.now += Stamp(1 + r.IntN(4_000_000))
	di := r.IntN(len(s.devs))
	d := s.devs[di]
	now := s.clock(d)
	addr := pick(r, poolAddr)
	fp := simKey(addr, r.IntN(4))
	switch op := r.IntN(24); op {
	case 0, 1, 2:
		var id EnvelopeID
		if r.IntN(4) == 0 || s.nextEnv == 0 {
			h := sha256Of([]byte(fmt.Sprintf("sim letter %d", s.nextEnv)))
			copy(id[:], h)
			s.nextEnv++
		} else {
			h := sha256Of([]byte(fmt.Sprintf("sim letter %d", r.IntN(s.nextEnv))))
			copy(id[:], h)
		}
		m := map[string]any{"type": TypeLetter, "content": sha256Of(id[:]), "size": uint64(100), "from": addr,
			"to": "owner@mail.example", "written": uint64(now / 1000), "sender": fp[:]}
		if r.IntN(6) == 0 {
			// Old email from the address.
			m["type"] = TypeOldEmail
			delete(m, "sender")
		} else if r.IntN(3) == 0 && len(d.State.Invitations) > 0 {
			var toks []Token
			for t := range d.State.Invitations {
				toks = append(toks, t)
			}
			sort.Slice(toks, func(i, j int) bool { return bytes.Compare(toks[i][:], toks[j][:]) < 0 })
			t := pick(r, toks)
			m["token"] = t[:]
		}
		if m["type"] == TypeLetter && r.IntN(10) == 0 {
			// A forged letter: the device that opened it wrote the
			// head without a sender (SYNC.md 6.1).
			delete(m, "sender")
		}
		tree, _ := decodeTree(enc(m))
		head, err := parseHead(tree)
		if err != nil {
			s.fail("head: %v", err)
		}
		if l := d.State.Letters[id]; l != nil && l.Head != nil {
			head = l.Head // the same envelope always has the same content
		}
		d.ReceiveLetter(now, id, head)
		if r.IntN(2) == 0 {
			d.Hidden[id] = true
		}
		if head.Sender != nil {
			s.logf("d%d receives %x from %s key %x", di, id[:2], head.From, head.Sender[:2])
		} else {
			s.logf("d%d receives %x, %s from %s", di, id[:2], head.Type, head.From)
		}
	case 3:
		d.LookUp(now, addr, fp)
		s.logf("d%d looks up %s: key %x", di, addr, fp[:2])
	case 4, 5:
		cv, _ := d.View().Contact(addr)
		if k, ok := s.fpIn(cv); ok {
			d.TrustKey(now, addr, k)
			s.decide(d, &event{kind: "key", addr: addr, value: "trust", fp: k, owner: true})
			s.logf("d%d trusts %s key %x", di, addr, k[:2])
		}
	case 6:
		if d.KeepCurrent(now, addr) == nil {
			cv, _ := d.View().Contact(addr)
			b, _ := hex.DecodeString(cv.Current)
			var k Fingerprint
			copy(k[:], b)
			s.decide(d, &event{kind: "key", addr: addr, value: "trust", fp: k, owner: true})
			s.logf("d%d keeps %s key %x", di, addr, k[:2])
		}
	case 7:
		cv, _ := d.View().Contact(addr)
		if k, ok := s.fpIn(cv); ok {
			d.RefuseKey(now, addr, k)
			s.decide(d, &event{kind: "key", addr: addr, value: "refuse", fp: k, owner: true})
			s.logf("d%d refuses %s key %x", di, addr, k[:2])
		}
	case 8:
		d.ScanInPerson(now, addr, fp)
		s.decide(d, &event{kind: "key", addr: addr, value: "trust", fp: fp, owner: true})
		s.logf("d%d scans %s key %x", di, addr, fp[:2])
	case 9:
		var before *Decision
		if c := d.State.Contacts[addr]; c != nil && c.Keys[fp] != nil {
			before = c.Keys[fp].Verdict
		}
		d.OpenInvitation(now, addr, fp, []byte{byte(r.IntN(3))})
		value := "invite-only"
		if before == nil || before.V == VerdictAccept {
			value = "accept"
		}
		s.decide(d, &event{kind: "key", addr: addr, value: value, fp: fp, owner: true})
		s.logf("d%d opens %s invitation with key %x (%s)", di, addr, fp[:2], value)
	case 10, 11:
		op := pick(r, relationOps)
		for _, e := range s.relate(d, now, addr, op, addr, []string{addr}) {
			s.decide(d, e)
		}
		s.logf("d%d sets %s %s", di, addr, op)
	case 12:
		name := pick(r, poolNames)
		d.Rename(now, addr, name)
		s.decide(d, &event{kind: "name", addr: addr, value: name, owner: true})
		s.logf("d%d names %s %q", di, addr, name)
	case 13:
		tok := pick(r, poolTok)
		d.CreateInvitation(now, tok, pick(r, []string{"", "friend@mail.test"}))
		for _, kind := range []string{"rel", "key"} {
			s.decide(d, &event{kind: kind, addr: "*", value: "create", token: tok})
		}
		s.logf("d%d creates invitation %x", di, tok[:2])
	case 14:
		d.ClaimHeld(now)
	case 15:
		if id, ok := s.someLetter(d); ok {
			switch r.IntN(4) {
			case 0:
				d.DeleteLetter(now, id)
			case 1:
				d.MarkRevokedDevice(now, id)
			default:
				d.OpenLetter(now, id)
			}
		}
	case 16:
		dev := pick(r, poolDev)
		name := pick(r, poolNames)
		d.RenameDevice(now, dev, name)
		s.decide(d, &event{kind: "devname", addr: hex.EncodeToString(dev[:]), value: name, owner: true})
	case 17:
		sch := randSchedule(r)
		d.SetSchedule(now, sch)
		s.decide(d, &event{kind: "sched", addr: "", value: fmt.Sprint(sch), owner: true})
	case 18:
		d.SetExt(now, addr, pick(r, []string{"x_color", "x_pin"}), pick(r, []any{"blue", uint64(1), true}))
		s.logf("d%d writes an extension field of %s", di, addr)
	case 19:
		// The delivery hour of this device comes.
		d.Deliver(0, afterEveryLetter)
		s.logf("d%d delivery hour", di)
	case 23:
		// A code or a link names another key for the address than the
		// lookup it starts returns, fp (SYNC.md 6.6).
		d.Mismatch(now, addr, fp)
		s.decide(d, &event{kind: "key", addr: addr, value: "doubt", fp: fp, owner: true})
		s.logf("d%d: a code or a link for %s names another key than %x", di, addr, fp[:2])
	case 20, 21, 22:
		b := s.devs[r.IntN(len(s.devs))]
		if b != d {
			partial := r.IntN(3) == 0
			s.sync(d, b, partial)
			s.logf("sync d%d -> another device (partial %v)", di, partial)
		}
	}
	for i, x := range s.devs {
		if bad := CheckInvariants(x.State, x.Replica.visible()); len(bad) > 0 {
			s.fail("device %d: %v", i, bad)
		}
		s.checkHidden(i, x)
		if x.HLC < x.State.MaxStamp() {
			s.fail("device %d clock %d behind its state %d", i, x.HLC, x.State.MaxStamp())
		}
	}
}

func (s *sim) someLetter(d *simDevice) (EnvelopeID, bool) {
	var ids []EnvelopeID
	for id := range d.State.Letters {
		if !d.Hidden[id] {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return EnvelopeID{}, false
	}
	sort.Slice(ids, func(i, j int) bool { return bytes.Compare(ids[i][:], ids[j][:]) < 0 })
	return pick(s.r, ids), true
}

// checkHidden: nothing a hidden letter caused shows on the device.
func (s *sim) checkHidden(i int, d *simDevice) {
	v := d.View()
	for id := range d.Hidden {
		if _, ok := v.Letter(id); ok {
			s.fail("device %d shows hidden letter %x", i, id[:2])
		}
	}
	// out: what the letter caused may show, it is not held or it is
	// deleted.
	out := func(id EnvelopeID) bool {
		l := d.State.Letters[id]
		return !d.Hidden[id] || l != nil && l.Deleted
	}
	// shown tells whether the device may know the key at the address.
	shown := func(addr string, fp Fingerprint) bool {
		if c := d.State.Contacts[addr]; c != nil {
			if k := c.Keys[fp]; k != nil && (k.Look != nil || k.Verdict != nil || (k.Mail != nil && out(k.Mail.Via))) {
				return true
			}
		}
		for id, l := range d.State.Letters {
			if !d.Hidden[id] && !l.Deleted && l.Head != nil && l.Head.Type == TypeLetter && l.Head.From == addr && l.Head.Sender != nil && *l.Head.Sender == fp {
				return true
			}
		}
		for _, inv := range d.State.Invitations {
			if inv.Claim != nil && inv.Claim.Address == addr && inv.Claim.Key == fp && out(inv.Claim.Via) {
				return true
			}
		}
		return false
	}
	for _, cv := range v.Contacts {
		addrs := append([]string{cv.Address}, cv.FormerAddresses...)
		for h := range cv.Keys {
			b, _ := hex.DecodeString(h)
			var fp Fingerprint
			copy(fp[:], b)
			if !slices.ContainsFunc(addrs, func(a string) bool { return shown(a, fp) }) {
				s.fail("device %d shows key %x of %s that only a hidden letter showed", i, fp[:2], cv.Address)
			}
		}
	}
}

// converge syncs every pair until nothing changes.
func (s *sim) converge() {
	for {
		changed := false
		for _, a := range s.devs {
			for _, b := range s.devs {
				if a == b {
					continue
				}
				before := EncodeState(b.State)
				s.sync(a, b, false)
				if !bytes.Equal(before, EncodeState(b.State)) {
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	for _, d := range s.devs {
		d.Hidden = map[EnvelopeID]bool{}
	}
	first := EncodeState(s.devs[0].State)
	for i, d := range s.devs[1:] {
		if !bytes.Equal(first, EncodeState(d.State)) {
			s.fail("device %d did not converge", i+1)
		}
	}
}

// checkLaterWins: on the converged state, a decision made after seeing
// every other decision about the same thing is what every device shows.
func (s *sim) checkLaterWins() {
	st := s.devs[0].State
	view := ViewOf(st, nil)
	claimed := map[string]map[Token]bool{}
	for tok, inv := range st.Invitations {
		if inv.Claim != nil {
			if claimed[inv.Claim.Address] == nil {
				claimed[inv.Claim.Address] = map[Token]bool{}
			}
			claimed[inv.Claim.Address][tok] = true
		}
	}
	maximal := func(kind, addr string) []*event {
		var set []*event
		for _, e := range s.events {
			if e.kind != kind {
				continue
			}
			if e.addr == addr || (e.addr == "*" && claimed[addr][e.token]) {
				set = append(set, e)
			}
		}
		var out []*event
		for _, e := range set {
			beaten := false
			for _, f := range set {
				if f.over[e.id] {
					beaten = true
				}
			}
			if !beaten {
				out = append(out, e)
			}
		}
		return out
	}
	for _, addr := range poolAddr {
		cv, _ := view.Contact(addr)
		blocked := cv.Relation == RelationBlocked
		if m := maximal("rel", addr); len(m) == 1 && m[0].owner {
			// The relation apart from the block; an invitation answer is
			// a decision too.
			if got := apartOf(st, addr); got != m[0].value {
				s.fail("%s: relation %s, the last decision was %s", addr, got, m[0].value)
			}
		}
		// Whatever the clocks: a block that no later decision held on its
		// device holds, and one that was lifted after every block does not.
		for _, b := range s.events {
			if b.kind != "block" || b.addr != addr || b.value != RelationBlocked {
				continue
			}
			lifted := false
			for _, e := range s.events {
				if e.kind == "block" && e.addr == addr && e.value == liftsBlocks && e.block >= b.block {
					lifted = true
				}
			}
			if !lifted && !blocked {
				s.fail("%s: relation %s, a block no decision saw was lifted", addr, cv.Relation)
			}
		}
		if m := maximal("block", addr); len(m) == 1 && blocked != (m[0].value == RelationBlocked) {
			s.fail("%s: blocked %v, the last decision was %s", addr, blocked, m[0].value)
		}
		if m := maximal("key", addr); len(m) == 1 && m[0].owner && len(claimed[addr]) == 0 {
			e := m[0]
			h := hex.EncodeToString(e.fp[:])
			switch e.value {
			case "trust", "accept":
				// A key compared in person stays current before one that
				// only an invitation link names; the link's key waits.
				waits := e.value == "accept" && cv.Verified && cv.Keys[h] == StatusPending
				if cv.Current != h && !waits {
					s.fail("%s: current key %.8s, the last decision trusted %.8s", addr, cv.Current, h)
				}
			case "refuse":
				if cv.Keys[h] != StatusRefused {
					s.fail("%s: key %.8s is %s, the last decision refused it", addr, h, cv.Keys[h])
				}
			case "doubt":
				// A key a code or a link contradicted after every
				// decision is never current.
				if cv.Current == h {
					s.fail("%s: key %.8s is current, a code or a link contradicted it last", addr, h)
				}
			}
		}
		if m := maximal("name", addr); len(m) == 1 && m[0].owner && cv.Name != m[0].value {
			s.fail("%s: name %q, the last rename was %q", addr, cv.Name, m[0].value)
		}
	}
	for _, dev := range poolDev {
		h := hex.EncodeToString(dev[:])
		if m := maximal("devname", h); len(m) == 1 {
			for _, dv := range view.Devices {
				if dv.ID == h && dv.Name != m[0].value {
					s.fail("device name %q, the last rename was %q", dv.Name, m[0].value)
				}
			}
		}
	}
	if m := maximal("sched", ""); len(m) == 1 {
		got := fmt.Sprint(*view.Schedule)
		if got != m[0].value {
			s.fail("schedule %s, the last choice was %s", got, m[0].value)
		}
	}
}

// finalDecisions: once every device has seen everything, one decision per
// address on a random device, with its clock wherever it is, must be what
// every device shows after the next synchronisation.
func (s *sim) finalDecisions() {
	r := s.r
	type want struct{ relation, name, current, refused string }
	wants := map[string]want{}
	for _, addr := range poolAddr {
		d := s.devs[r.IntN(len(s.devs))]
		s.now += Stamp(1 + r.IntN(1000))
		now := s.clock(d)
		if r.IntN(3) == 0 {
			now -= year // a clock set back changes nothing
		}
		w := want{}
		switch r.IntN(6) {
		case 0:
			op := pick(r, relationOps)
			cv, _ := d.View().Contact(addr)
			switch w.relation = op; op {
			case opBlockAndDelete:
				w.relation = RelationBlocked
			case opUnblock:
				w.relation = ""
				if _, known := d.View().Contact(addr); known {
					w.relation = apart(d.Replica, addr)
				}
			case RelationDeclined:
				if cv.Relation == RelationBlocked {
					w.relation = RelationBlocked
				}
			}
			s.relate(d, now, addr, op, addr, []string{addr})
		case 1:
			w.name = pick(r, poolNames[:4])
			d.Rename(now, addr, w.name)
		case 2:
			fp := simKey(addr, r.IntN(4))
			d.ScanInPerson(now, addr, fp)
			w.current = hex.EncodeToString(fp[:])
		case 3:
			cv, _ := d.View().Contact(addr)
			if fp, ok := s.fpIn(cv); ok {
				d.TrustKey(now, addr, fp)
				w.current = hex.EncodeToString(fp[:])
			}
		case 4:
			cv, _ := d.View().Contact(addr)
			if fp, ok := s.fpIn(cv); ok {
				d.RefuseKey(now, addr, fp)
				w.refused = hex.EncodeToString(fp[:])
			}
		case 5:
			if d.KeepCurrent(now, addr) == nil {
				cv, _ := d.View().Contact(addr)
				w.current = cv.Current
				if len(cv.Pending) > 0 {
					s.fail("%s: keys wait after keeping the current key", addr)
				}
			}
		}
		wants[addr] = w
	}
	s.converge()
	for di, d := range s.devs {
		v := d.View()
		for addr, w := range wants {
			cv, _ := v.Contact(addr)
			switch {
			case w.relation != "" && cv.Relation != w.relation:
				s.fail("device %d, %s: relation %s after the owner chose %s", di, addr, cv.Relation, w.relation)
			case w.name != "" && cv.Name != w.name:
				s.fail("device %d, %s: name %q after the owner chose %q", di, addr, cv.Name, w.name)
			case w.current != "" && (cv.Current != w.current || len(cv.Pending) > 0 || cv.Warning):
				s.fail("device %d, %s: current %.8s pending %v after the owner chose %.8s", di, addr, cv.Current, cv.Pending, w.current)
			case w.refused != "" && cv.Keys[w.refused] != StatusRefused:
				s.fail("device %d, %s: key %.8s is %s after the owner refused it", di, addr, w.refused, cv.Keys[w.refused])
			}
		}
	}
}

func runSim(t *testing.T, seed uint64, steps int) {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	s := &sim{t: t, r: r, now: simBase}
	n := 3 + r.IntN(4)
	for range n {
		s.devs = append(s.devs, &simDevice{Replica: NewReplica(), known: map[int]bool{}})
	}
	// One device's clock is a year off, ahead or behind, until it is fixed.
	skewed := s.devs[0]
	skewed.offset, skewed.neg = year+Stamp(r.IntN(1000)), r.IntN(2) == 0
	fixAt := steps / 3
	for i := range steps {
		if i == fixAt {
			skewed.offset = 0
		}
		s.step()
	}
	s.converge()
	s.checkLaterWins()
	s.finalDecisions()
	if bad := CheckInvariants(s.devs[0].State, nil); len(bad) > 0 {
		s.fail("converged state: %v", bad)
	}
	// Merging again changes nothing, in any order.
	a := Join(s.devs[0].State, s.devs[n-1].State)
	if !Equal(a, s.devs[0].State) {
		s.fail("converged state is not a fixpoint")
	}
}

func TestDevicesConverge(t *testing.T) {
	sims := trials(t, 150, 30)
	for i := range sims {
		seed := uint64(1000 + i)
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			runSim(t, seed, 200)
		})
	}
}
