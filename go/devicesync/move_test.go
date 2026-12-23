package devicesync

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"slices"
	"sort"
	"testing"
)

// The simulation of people who change their addresses (SYNC.md 6.8): they
// move, move back, hide where they went, lose everything and get a new
// key; post offices answer lookups with what they know, and some lie. The
// owner's devices learn of it at different times, or only from each other.

// mover is a person the owner writes with.
type mover struct {
	name  string
	key   Fingerprint
	old   []Fingerprint // keys the person lost
	at    string
	addrs []string // every address, in order
	// false: the key a lying post office shows for this person's address,
	// and the address it claims the person moved to.
	falseKey Fingerprint
	falseTo  string
}

// post is what the post office of one address knows.
type post struct {
	who  *mover
	key  Fingerprint // of the last record
	to   string      // where the pointer leads, if the person left
	left bool
	show bool
	lies bool
}

type moveSim struct {
	*sim
	people  []*mover
	posts   map[string]*post
	late    []lateLetter
	checks  map[*simDevice][]lateLetter // to make at the delivery hour
	nextID  int
	letters int
	// separated counts the thief's addresses the owner took away.
	separated int
}

type lateLetter struct {
	id   EnvelopeID
	from string
	key  Fingerprint
	to   int // device
	// fresh: the device had not seen the key at the address before.
	fresh bool
}

func testKey(label string) Fingerprint { return sha256.Sum256([]byte("move test " + label)) }

func (s *moveSim) newAddress(p *mover) string {
	s.nextID++
	return fmt.Sprintf("%s%d@%s", p.name, s.nextID, pick(s.r, []string{"mail.example", "letters.example", "b.test"}))
}

// answer is a post office's answer to a lookup, as a client verifies it:
// the key of the record, and the address it points to if the person left.
func (s *moveSim) answer(addr string, lied bool) (key Fingerprint, to string, live, ok bool) {
	p := s.posts[addr]
	switch {
	case p == nil:
		return Fingerprint{}, "", false, false
	case lied && p.lies:
		return p.who.falseKey, p.who.falseTo, p.who.falseTo == "", true
	case !p.left:
		return p.key, "", true, true
	case p.show:
		return p.key, p.to, false, true
	}
	return Fingerprint{}, "", false, false
}

// follow looks an address up and follows the pointers, each signed by the
// key of the record it comes with. It returns the last address and the key
// there.
func (s *moveSim) follow(addr string, lied bool) (string, Fingerprint, bool) {
	for range 5 {
		key, to, live, ok := s.answer(addr, lied)
		if !ok || live {
			return addr, key, ok
		}
		addr = to
	}
	return "", Fingerprint{}, false
}

func keyOf(h string) *Fingerprint {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		return nil
	}
	var fp Fingerprint
	copy(fp[:], b)
	return &fp
}

// write is the owner writing to a contact: the device asks the post office
// where the person is now. It returns where the letter went and the key
// it was sealed to.
func (s *moveSim) write(d *simDevice, addr string, lied bool) (string, *Fingerprint) {
	now := s.clock(d)
	cv, known := d.View().Contact(addr)
	if !known {
		cv = ContactView{Address: addr}
	}
	pin := keyOf(cv.Current)
	live, key, ok := s.follow(cv.Address, lied)
	if pin != nil && (!ok || key != *pin) {
		// Not there: the contact's other addresses. The pinned key wins,
		// then the first answer.
		for _, a := range cv.FormerAddresses {
			if l, k, ok2 := s.follow(a, lied); ok2 && (!ok || k == *pin) {
				live, key, ok = l, k, true
				if k == *pin {
					break
				}
			}
		}
	}
	switch {
	case !ok:
		return "", nil
	case pin != nil && key == *pin:
		d.FindPerson(now, live, key)
		return live, pin
	default:
		// Another key: it waits for the owner's decision at the contact,
		// and the address that showed it is known with it.
		d.LookUp(now, cv.Address, key)
		if live != cv.Address {
			d.LookUp(now, live, key)
		}
		if pin == nil {
			return live, &key
		}
		return "", nil
	}
}

// open is a device checking where the writer of a letter is now, once the
// letter may show: a letter signed by the contact's current key, from an
// address where the device had not seen that key. Only if the present
// address answers that the person left does the contact follow the letter.
func (s *moveSim) open(d *simDevice, l lateLetter) {
	cv, ok := d.View().Contact(l.from)
	if !l.fresh || !ok || cv.Current != hex.EncodeToString(l.key[:]) || cv.Address == l.from {
		return
	}
	now := s.clock(d)
	switch p := s.posts[cv.Address]; {
	case p == nil:
		return // not found: nothing says the person left
	case !p.left:
		if p.key == l.key {
			d.FindPerson(now, cv.Address, l.key)
		}
		return
	}
	// 410: the person left the present address.
	if live, key, ok := s.follow(l.from, false); ok && key == l.key {
		d.FindPerson(now, live, key)
	}
}

func (s *moveSim) receive(l lateLetter) {
	d := s.devs[l.to]
	m := map[string]any{"type": TypeLetter, "content": sha256Of(l.id[:]), "size": uint64(100), "from": l.from,
		"to": "owner@mail.example", "written": uint64(s.now / 1000), "sender": l.key[:]}
	tree, _ := decodeTree(enc(m))
	head, err := parseHead(tree)
	if err != nil {
		s.fail("head: %v", err)
	}
	for _, o := range s.devs {
		if x := o.State.Letters[l.id]; x != nil && x.Head != nil {
			head = x.Head // the same envelope has the same content
		}
	}
	if c := d.State.Contacts[l.from]; c == nil || c.Keys[l.key] == nil {
		l.fresh = true
	}
	d.ReceiveLetter(s.clock(d), l.id, head)
	s.logf("d%d receives %x from %s key %x", l.to, l.id[:2], l.from, l.key[:2])
	if s.r.IntN(2) == 0 {
		d.Hidden[l.id] = true
		s.checks[d] = append(s.checks[d], l)
		return
	}
	s.open(d, l)
}

// mail is a person writing to the owner: some devices get the letter now,
// some later, some never.
func (s *moveSim) mail(from string, key Fingerprint) {
	s.letters++
	var id EnvelopeID
	copy(id[:], sha256Of([]byte(fmt.Sprintf("move letter %d", s.letters))))
	for i := range s.devs {
		l := lateLetter{id: id, from: from, key: key, to: i}
		switch s.r.IntN(4) {
		case 0, 1:
			s.receive(l)
		case 2:
			s.late = append(s.late, l)
		}
	}
}

func (s *moveSim) move(p *mover) {
	s.posts[p.at].left, s.posts[p.at].show = true, true
	s.posts[p.at].key = p.key
	if s.r.IntN(4) == 0 {
		s.posts[p.at].show = false
	}
	to := ""
	for _, a := range p.addrs {
		if a != p.at && s.r.IntN(4) == 0 {
			to = a
		}
	}
	if to == "" {
		to = s.newAddress(p)
		p.addrs = append(p.addrs, to)
	}
	s.logf("%s moves from %s to %s (shown %v)", p.name, p.at, to, s.posts[p.at].show)
	p.at = to
	s.posts[to] = &post{who: p, key: p.key}
	// The pointers the person can still sign lead to the new address.
	for _, a := range p.addrs {
		if x := s.posts[a]; x.left && x.key == p.key {
			x.to = to
		}
	}
}

// known is the contact a device shows for a person, by any address.
func (s *moveSim) contactsOf(v View, p *mover) []ContactView {
	var out []ContactView
	for _, cv := range v.Contacts {
		if slices.ContainsFunc(append([]string{cv.Address}, cv.FormerAddresses...), func(a string) bool { return slices.Contains(p.addrs, a) }) {
			out = append(out, cv)
		}
	}
	return out
}

type moveMode struct{ newKeys, lies bool }

func (s *moveSim) step(mode moveMode) {
	r := s.r
	s.now += Stamp(1 + r.IntN(4_000_000))
	di := r.IntN(len(s.devs))
	d := s.devs[di]
	now := s.clock(d)
	p := pick(r, s.people)
	list := s.contactsOf(d.View(), p)
	switch op := r.IntN(24); {
	case op < 5:
		s.mail(p.at, p.key)
	case op < 6:
		s.move(p)
	case op < 10:
		addr := p.at
		if len(list) > 0 {
			addr = pick(r, list).Address
		}
		lied := mode.lies && r.IntN(4) == 0
		to, key := s.write(d, addr, lied)
		s.logf("d%d writes to %s (lied %v): %q", di, addr, lied, to)
		if key != nil && *key == p.key && to != p.at {
			s.fail("d%d: a letter to %s sealed for %s went to %q, not %s", di, addr, p.name, to, p.at)
		}
		if key == nil && len(list) == 1 && list[0].Current == hex.EncodeToString(p.key[:]) && s.reachable(list[0], p) {
			s.fail("d%d: a letter to %s was not delivered, %s is at %s", di, addr, p.name, p.at)
		}
	case op < 11:
		if len(s.late) > 0 {
			i := r.IntN(len(s.late))
			l := s.late[i]
			s.late = slices.Delete(s.late, i, i+1)
			s.receive(l)
		}
	case op < 13:
		d.Deliver(0, afterEveryLetter)
		s.logf("d%d delivery hour", di)
		for _, l := range s.checks[d] {
			s.open(d, l)
		}
		s.checks[d] = nil
	case op < 14 && len(list) == 1:
		s.decideRelation(d, p, list[0].Address, pick(r, relationOps))
	case op < 15 && len(list) == 1:
		name := pick(r, poolNames)
		d.Rename(now, pick(r, append([]string{list[0].Address}, list[0].FormerAddresses...)), name)
		s.decide(d, &event{kind: "name", addr: p.name, value: name, owner: true})
		s.logf("d%d names %s %q", di, p.name, name)
	case op < 16 && len(list) > 0:
		// The safety code or the QR code of the person's phone, written
		// once a lookup of the address returned the key it names. A
		// lookup that returns another key casts doubt on that key.
		key, _, live, ok := s.answer(p.at, mode.lies && r.IntN(4) == 0)
		switch {
		case ok && live && key == p.key:
			d.LookUp(now, p.at, key)
			d.ScanInPerson(now, p.at, p.key)
			s.logf("d%d compares %s in person", di, p.name)
		case ok && live:
			d.Mismatch(now, p.at, key)
			s.logf("d%d: the code of %s names another key than %x", di, p.name, key[:2])
		}
	case op < 17 && mode.newKeys:
		if r.IntN(3) == 0 {
			p.old = append(p.old, p.key)
			p.key = testKey(fmt.Sprintf("%s key %d", p.name, len(p.old)))
			s.posts[p.at].key = p.key
			s.logf("%s gets the new key %x", p.name, p.key[:2])
		}
	case op < 18 && len(list) > 0:
		cv := pick(r, list)
		if len(cv.Pending) > 0 {
			s.settlePending(d, p, cv)
		}
	case op < 19 && mode.lies:
		// The false key, or a key the person lost, writes from its own
		// address.
		key := p.falseKey
		if len(p.old) > 0 && r.IntN(2) == 0 {
			key = pick(r, p.old)
		}
		from := fmt.Sprintf("thief.of.%s%d@b.test", p.name, r.IntN(2))
		s.mail(from, key)
	default:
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
		if !mode.newKeys && !mode.lies {
			// One key for life: never more than one contact, once the
			// letters that showed the key may show.
			all := ViewOf(x.State, nil)
			for _, p := range s.people {
				if l := s.contactsOf(all, p); len(l) > 1 {
					s.fail("device %d shows %s as %d contacts", i, p.name, len(l))
				}
			}
		}
	}
}

// reachable tells whether a post office of one of the contact's addresses
// says where the person is.
func (s *moveSim) reachable(cv ContactView, p *mover) bool {
	for _, a := range append([]string{cv.Address}, cv.FormerAddresses...) {
		if x := s.posts[a]; x != nil && !x.lies && x.key == p.key && (!x.left || x.show) {
			return true
		}
	}
	return false
}

func (s *moveSim) decideRelation(d *simDevice, p *mover, addr, op string) {
	for _, e := range s.relate(d, s.clock(d), addr, op, p.name, p.addrs) {
		s.decide(d, e)
	}
	s.logf("sets %s (%s) %s", p.name, addr, op)
}

// settlePending: the owner knows the person, and trusts the key they have
// now or refuses one they never had.
func (s *moveSim) settlePending(d *simDevice, p *mover, cv ContactView) {
	for _, h := range cv.Pending {
		k := *keyOf(h)
		if k == p.key {
			d.TrustKey(s.clock(d), cv.Address, k)
			s.logf("trusts key %x of %s", k[:2], p.name)
			return
		}
	}
	if cv.Current == hex.EncodeToString(p.key[:]) {
		d.RefuseKey(s.clock(d), cv.Address, *keyOf(cv.Pending[0]))
		s.logf("refuses key %.4s of %s", cv.Pending[0], p.name)
	}
}

func (s *moveSim) maximal(kind, who string) []*event {
	var out []*event
	for _, e := range s.events {
		if e.kind != kind || e.addr != who {
			continue
		}
		beaten := false
		for _, f := range s.events {
			beaten = beaten || f.kind == kind && f.addr == who && f.over[e.id]
		}
		if !beaten {
			out = append(out, e)
		}
	}
	return out
}

func runMoveSim(t *testing.T, seed uint64, steps int, mode moveMode) {
	r := rand.New(rand.NewPCG(seed, 11))
	s := &moveSim{sim: &sim{t: t, r: r, now: simBase}, posts: map[string]*post{}, checks: map[*simDevice][]lateLetter{}}
	n := 2 + r.IntN(4)
	for range n {
		s.devs = append(s.devs, &simDevice{Replica: NewReplica(), known: map[int]bool{}})
	}
	s.devs[0].offset, s.devs[0].neg = year, r.IntN(2) == 0
	for _, name := range []string{"xenia", "carol"} {
		p := &mover{name: name, key: testKey(name + " key 0"), falseKey: testKey(name + " false")}
		p.at = s.newAddress(p)
		p.addrs = []string{p.at}
		s.posts[p.at] = &post{who: p, key: p.key, lies: mode.lies && r.IntN(2) == 0}
		if r.IntN(2) == 0 {
			p.falseTo = "thief.of." + name + "0@b.test"
			s.posts[p.falseTo] = &post{who: &mover{name: "thief"}, key: p.falseKey}
		}
		s.people = append(s.people, p)
	}
	for i := range steps {
		if i == steps/3 {
			s.devs[0].offset = 0
		}
		s.step(mode)
	}
	s.converge()
	check := func() {
		view := s.devs[0].View()
		for i, d := range s.devs {
			if v := d.View(); !sameView(v, view) {
				s.fail("device %d shows something else than device 0", i)
			}
			if bad := CheckInvariants(d.State, nil); len(bad) > 0 {
				s.fail("device %d: %v", i, bad)
			}
		}
	}
	check()
	for _, p := range s.people {
		view := s.devs[0].View()
		list := s.contactsOf(view, p)
		if len(list) == 0 {
			continue
		}
		if !mode.newKeys && !mode.lies {
			// Decisions follow the person, whatever address a device knew.
			if m := s.maximal("name", p.name); len(m) == 1 && list[0].Name != m[0].value {
				s.fail("%s is named %q, the last name was %q", p.name, list[0].Name, m[0].value)
			}
			if m := s.maximal("rel", p.name); len(m) == 1 {
				if got := apartOf(s.devs[0].State, list[0].Address); got != m[0].value {
					s.fail("%s is %s apart from a block, the last decision was %s", p.name, got, m[0].value)
				}
			}
			blocked := list[0].Relation == RelationBlocked
			if m := s.maximal("block", p.name); len(m) == 1 && blocked != (m[0].value == RelationBlocked) {
				s.fail("%s: blocked %v, the last decision was %s", p.name, blocked, m[0].value)
			}
			for _, b := range s.events {
				seen := func(e *event) bool {
					return e.kind == "block" && e.addr == p.name && e.value == liftsBlocks && e.block >= b.block
				}
				if b.kind == "block" && b.addr == p.name && b.value == RelationBlocked && !blocked && !slices.ContainsFunc(s.events, seen) {
					s.fail("%s is %s, but a block no decision saw was lifted", p.name, list[0].Relation)
				}
			}
		}
		// The person makes the address shown again, and the owner writes
		// from any device and decides about the keys that wait: then every
		// device shows the person once, where they are, with their key.
		for _, a := range p.addrs {
			if a != p.at {
				s.posts[a].show = true
			}
		}
		d := pick(r, s.devs)
		for round := range 8 {
			s.now += 1000
			for _, cv := range s.contactsOf(d.View(), p) {
				s.write(d, cv.Address, false)
			}
			for _, cv := range s.contactsOf(d.View(), p) {
				if round == 5 && cv.Current != hex.EncodeToString(p.key[:]) {
					// The owner compares the person's code with this
					// contact: also a key refused before, or of what looks
					// like another contact, is this person's.
					s.logf("compares with %s: %s has key %x", cv.Address, p.name, p.key[:2])
					d.TrustKey(s.clock(d), cv.Address, p.key)
				} else if len(cv.Pending) > 0 {
					s.settlePending(d, p, cv)
				}
			}
		}
		s.converge()
		check()
		view = s.devs[0].View()
		list = s.contactsOf(view, p)
		if len(list) != 1 || list[0].Address != p.at || list[0].Current != hex.EncodeToString(p.key[:]) || list[0].Warning {
			s.fail("%s (key %x) is at %s, shown as %+v", p.name, p.key[:4], p.at, list)
		}
		// A thief's address can be among the former ones, if the thief had
		// the person's key while the owner trusted it. The owner says that
		// it is not the person's and blocks it. A decision the owner made
		// at that address may have kept another of the thief's addresses
		// apart: that one joins the person now, and the owner separates it
		// too. Nothing else changes.
		before := list[0]
		foreign := func(a string) bool { return !slices.Contains(p.addrs, a) }
		for range 3 {
			if len(list) != 1 || !slices.ContainsFunc(list[0].FormerAddresses, foreign) {
				break
			}
			for _, a := range list[0].FormerAddresses {
				if foreign(a) {
					s.separated++
					d.SeparateAddress(s.clock(d), a)
					d.Block(s.clock(d), a)
				}
			}
			s.converge()
			list = s.contactsOf(s.devs[0].View(), p)
		}
		if len(list) == 1 && list[0].Relation == RelationBlocked {
			s.decideRelation(d, p, list[0].Address, pick(r, []string{RelationContact, opUnblock}))
		}
		s.converge()
		check()
		after := s.contactsOf(s.devs[0].View(), p)
		if len(after) != 1 || after[0].Address != p.at || after[0].Warning || after[0].Name != before.Name || after[0].Relation == RelationBlocked ||
			slices.ContainsFunc(after[0].FormerAddresses, foreign) {
			s.fail("%s without the thief: %+v, before: %+v", p.name, after, before)
		}
		list = after
		// A block made now holds for letters from any address, old or new:
		// what came before stays in the Mailbox, nothing later shows. A
		// block and delete removed every letter of the person the device
		// held (relate checks it); a letter another device stored without
		// knowing of the block, with an earlier stamp, came before it.
		op := pick(r, []string{RelationBlocked, opBlockAndDelete})
		s.decideRelation(d, p, pick(r, append([]string{list[0].Address}, list[0].FormerAddresses...)), op)
		var at Stamp
		for _, a := range p.addrs {
			if c := d.State.Contacts[a]; c != nil && c.isBlocked() && (at == 0 || *c.Blocked < at) {
				at = *c.Blocked
			}
		}
		s.move(p)
		s.mail(p.at, p.key)
		s.converge()
		view = s.devs[0].View()
		for id, l := range s.devs[0].State.Letters {
			lv, ok := view.Letter(id)
			if !ok || lv.Section == SectionHidden || l.Head.Sender == nil || *l.Head.Sender != p.key {
				continue
			}
			if lv.Section != SectionMailbox || *l.Received >= at {
				s.fail("a letter from %s, received at %d, shows in %s although %s is blocked since %d (%s)", l.Head.From, *l.Received, lv.Section, p.name, at, op)
			}
		}
	}
	a := Join(s.devs[0].State, s.devs[n-1].State)
	if !bytes.Equal(EncodeState(a), EncodeState(s.devs[0].State)) {
		s.fail("converged state is not a fixpoint")
	}
}

func TestPeopleMove(t *testing.T) {
	sims := trials(t, 300, 60)
	for name, mode := range map[string]moveMode{"honest": {}, "new-keys": {newKeys: true}, "lies": {newKeys: true, lies: true}} {
		for i := range sims {
			seed := uint64(1 + i)
			t.Run(fmt.Sprintf("%s/%d", name, seed), func(t *testing.T) {
				t.Parallel()
				runMoveSim(t, seed, 150, mode)
			})
		}
	}
}

// Nobody grows a contact without bound by writing from ever new addresses,
// and a block holds also beyond the bound.
func TestManyAddresses(t *testing.T) {
	d := NewReplica()
	key := testKey("many")
	now := VectorTime
	for i := range 2 * MaxAddressesRecorded {
		now += 1000
		addr := fmt.Sprintf("many%02d@b.test", i)
		m := map[string]any{"type": TypeLetter, "content": sha256Of([]byte(addr)), "size": uint64(1), "from": addr, "to": vOwn, "written": uint64(1), "sender": key[:]}
		tree, _ := decodeTree(enc(m))
		head, err := parseHead(tree)
		if err != nil {
			t.Fatal(err)
		}
		d.ReceiveLetter(now, vEnv(addr), head)
		d.FindPerson(now, addr, key)
	}
	v := d.View()
	if len(v.Contacts) != 1 || len(v.Contacts[0].FormerAddresses) != MaxAddressesRecorded-1 {
		t.Fatalf("%d contacts, %d former addresses", len(v.Contacts), len(v.Contacts[0].FormerAddresses))
	}
	d.SetRelation(now, "many00@b.test", RelationBlocked)
	for id, l := range d.State.Letters {
		if !l.Deleted {
			t.Fatalf("the block left the request %x", id[:2])
		}
	}
	far := fmt.Sprintf("many%02d@b.test", 2*MaxAddressesRecorded)
	m := map[string]any{"type": TypeLetter, "content": sha256Of([]byte(far)), "size": uint64(1), "from": far, "to": vOwn, "written": uint64(1), "sender": key[:]}
	tree, _ := decodeTree(enc(m))
	head, err := parseHead(tree)
	if err != nil {
		t.Fatal(err)
	}
	d.ReceiveLetter(now+1000, vEnv(far), head)
	for _, l := range d.View().Letters {
		if l.Section != SectionHidden {
			t.Fatalf("a letter of a blocked person shows in %s", l.Section)
		}
	}
}

// The grouping does not depend on the order of anything: shuffled
// addresses and keys give the same contacts.
func TestGroupingIsSymmetric(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 5))
	for i := range trials(t, 5000, 500) {
		s := Join(randState(r), randState(r))
		p := peopleOf(s)
		for addr, who := range p.contacts {
			if !slices.Contains(who.addrs, addr) {
				t.Fatalf("%d: %s is not in its contact", i, addr)
			}
			for _, a := range who.addrs {
				if p.contacts[a] != who {
					t.Fatalf("%d: %s belongs to two contacts", i, a)
				}
			}
		}
		want, _ := hexState(s)
		for range 5 {
			if got, _ := hexState(Join(NewState(), s)); got != want {
				t.Fatalf("%d: the view differs between runs", i)
			}
		}
	}
}

func hexState(s *State) (string, error) {
	v := ViewOf(s, nil)
	sort.Slice(v.Letters, func(i, j int) bool { return v.Letters[i].ID < v.Letters[j].ID })
	return string(marshalFile(v)), nil
}
