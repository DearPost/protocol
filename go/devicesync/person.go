package devicesync

import (
	"bytes"
	"slices"
	"sort"
)

// A person is their identity key; an address only says where letters go
// (PROTOCOL.md 6.8). Facts are stored by address, and the view puts the
// addresses at which one key was trusted together into one contact
// (SYNC.md 6.8). The grouping is never stored: it is a function of the
// merged facts, so devices that hold the same facts show the same contact
// at the same address, in whatever order they learned them.

// sight is what one address's own facts say about one key.
type sight struct {
	// first is when the key was first seen at the address: in a letter, a
	// lookup or an answer to an invitation. 0: never.
	first Stamp
	// named is the latest time an invitation link or a comparison by the
	// code named the key together with the address. 0: never.
	named Stamp
	// found is when a check last found the person at the address.
	found Stamp
	// verdict is the owner's decision about the key at the address.
	verdict *Decision
}

// until is when the owner's decision at the address ended the trust in
// the key.
func (s sight) until() Stamp {
	if s.verdict != nil && s.verdict.V != VerdictAccept {
		return s.verdict.T
	}
	return MaxStamp
}

// place is one address with its own facts.
type place struct {
	address string
	sights  map[Fingerprint]sight
}

func (p *place) firstSight() Stamp {
	out := MaxStamp
	for _, s := range p.sights {
		if s.first > 0 {
			out = min(out, s.first)
		}
	}
	return out
}

// person is the addresses of one contact.
type person struct {
	// addrs are the addresses, the home first: the one where a key was
	// seen first.
	addrs []string
	// outside are the owner's decisions at addresses of other contacts
	// that also hold here.
	outside map[Fingerprint]*Decision
}

func (c *person) home() string { return c.addrs[0] }

// people are the contacts of a filtered state, by address.
type people struct {
	places map[string]*place
	// ended are the addresses where a key was seen and the owner refused or
	// retired it.
	ended    map[Fingerprint][]*place
	contacts map[string]*person
	// blockedKeys are the keys of blocked contacts, once analyze ran.
	blockedKeys map[Fingerprint]bool
}

// barred tells whether the owner had refused or retired the key at another
// address before it was first seen at this one.
func (p *people) barred(pl *place, fp Fingerprint) bool {
	for _, other := range p.ended[fp] {
		if other != pl && other.sights[fp].until() < pl.sights[fp].first {
			return true
		}
	}
	return false
}

// trusted tells whether the key was the person's at the address at some
// time: the owner accepted or retired it for the contact there; or nobody
// decided about it there, and it was the first key seen there (trust on
// first use), leaving out keys that were barred or that the owner refused
// or retired there. A link or a code alone proves nothing: anyone can make
// one that names their own address with another person's key. So a key
// that a link or a comparison named at the address, and that was never
// seen there, links nothing, whatever the owner decided about it later.
func (p *people) trusted(pl *place, fp Fingerprint) bool {
	s := pl.sights[fp]
	if s.first == 0 && s.named > 0 {
		return false
	}
	if s.verdict != nil {
		return s.verdict.V != VerdictRefuse
	}
	if s.first == 0 || p.barred(pl, fp) {
		return false
	}
	for other, o := range pl.sights {
		if o.first > 0 && (o.first < s.first || o.first == s.first && bytes.Compare(other[:], fp[:]) < 0) && !p.barred(pl, other) && o.until() == MaxStamp {
			return false
		}
	}
	return true
}

// of returns the contact of an address, also of one without any facts.
func (p *people) of(address string) *person {
	if c := p.contacts[address]; c != nil {
		return c
	}
	return &person{addrs: []string{address}}
}

func placesOf(s *State) map[string]*place {
	places := map[string]*place{}
	at := func(addr string) *place {
		if places[addr] == nil {
			places[addr] = &place{address: addr, sights: map[Fingerprint]sight{}}
		}
		return places[addr]
	}
	see := func(x *sight, t Stamp) {
		if x.first == 0 || t < x.first {
			x.first = t
		}
	}
	for addr, c := range s.Contacts {
		pl := at(addr)
		for fp, k := range c.Keys {
			x := sight{verdict: k.Verdict, found: ptrStamp(k.Found), named: max(ptrStamp(k.Invite), ptrStamp(k.Person))}
			if k.Look != nil {
				see(&x, *k.Look)
			}
			if k.Mail != nil {
				see(&x, k.Mail.T)
			}
			pl.sights[fp] = x
		}
	}
	for _, inv := range s.Invitations {
		if !inv.answered() {
			continue
		}
		pl := at(inv.Claim.Address)
		x := pl.sights[inv.Claim.Key]
		see(&x, inv.Claim.T)
		x.verdict = joinDecision(x.verdict, &Decision{T: *inv.Created, V: VerdictAccept}, verdictStrength)
		pl.sights[inv.Claim.Key] = x
	}
	return places
}

func peopleOf(s *State) *people {
	p := &people{places: placesOf(s), ended: map[Fingerprint][]*place{}, contacts: map[string]*person{}}
	group := map[string]string{} // union-find
	var root func(string) string
	root = func(a string) string {
		if group[a] != a {
			group[a] = root(group[a])
		}
		return group[a]
	}
	for addr, pl := range p.places {
		group[addr] = addr
		for fp, x := range pl.sights {
			if x.first > 0 && x.until() < MaxStamp {
				p.ended[fp] = append(p.ended[fp], pl)
			}
		}
	}
	trusted := map[Fingerprint][]*place{}
	for _, pl := range p.places {
		for fp := range pl.sights {
			if p.trusted(pl, fp) {
				trusted[fp] = append(trusted[fp], pl)
			}
		}
	}
	// Two addresses are one person's if the same key was trusted at both,
	// and seen at each before the owner's decision at the other ended the
	// trust in it.
	for fp, list := range trusted {
		for i, a := range list {
			for _, b := range list[:i] {
				if a.sights[fp].first <= b.sights[fp].until() && b.sights[fp].first <= a.sights[fp].until() {
					group[root(a.address)] = root(b.address)
				}
			}
		}
	}
	contacts := map[string]*person{}
	for addr := range p.places {
		r := root(addr)
		if contacts[r] == nil {
			contacts[r] = &person{outside: map[Fingerprint]*Decision{}}
		}
		contacts[r].addrs = append(contacts[r].addrs, addr)
		p.contacts[addr] = contacts[r]
	}
	for _, c := range contacts {
		sort.Slice(c.addrs, func(i, j int) bool {
			a, b := p.places[c.addrs[i]].firstSight(), p.places[c.addrs[j]].firstSight()
			return a < b || a == b && bytes.Compare(textKey(c.addrs[i]), textKey(c.addrs[j])) < 0
		})
		// A key first seen at this contact after the owner refused or
		// retired it at another one is judged by that decision. Otherwise
		// a lost phone's key would be trusted again from any new address.
		first := map[Fingerprint]Stamp{}
		for _, a := range c.addrs {
			for fp, x := range p.places[a].sights {
				if x.first > 0 && (first[fp] == 0 || x.first < first[fp]) {
					first[fp] = x.first
				}
			}
		}
		for fp, t := range first {
			for _, pl := range p.ended[fp] {
				if x := pl.sights[fp]; x.until() < t && p.contacts[pl.address] != c {
					c.outside[fp] = joinDecision(c.outside[fp], x.verdict, verdictStrength)
				}
			}
		}
	}
	return p
}

// facts are the joined facts of every address of the contact, whether
// the owner blocked any of them, and the stamp of that block: the
// earliest `blocked` of the addresses that are blocked (SYNC.md 6.2). A
// block is never joined with what lifted another address's block.
func (c *person) facts(s *State) (joined *Contact, blocked bool, blockedAt Stamp) {
	joined = &Contact{}
	for _, a := range c.addrs {
		if x := s.Contacts[a]; x != nil {
			joined = joinContact(joined, x)
			if x.isBlocked() && (!blocked || *x.Blocked < blockedAt) {
				blocked, blockedAt = true, *x.Blocked
			}
		}
	}
	return joined, blocked, blockedAt
}

// present is the address letters go to: where a check last found the
// person with the current key; else where the current key was first seen
// earliest, so that a letter from another address never moves the contact
// without a check; else, if it was never seen, where a link or a
// comparison last named it; else the first two rules for every key of the
// contact the owner did not refuse; else the home.
func (p *people) present(c *person, current *Fingerprint, statuses map[Fingerprint]string) string {
	// earliest ranks an earlier first sight higher; 0: none.
	earliest := func(first Stamp) Stamp {
		if first == 0 {
			return 0
		}
		return MaxStamp + 1 - first
	}
	best, rank := c.home(), [5]Stamp{}
	for _, a := range c.addrs {
		var x [5]Stamp
		if p.places[a] != nil {
			for fp, s := range p.places[a].sights {
				if current != nil && fp == *current {
					x[0], x[1], x[2] = s.found, earliest(s.first), s.named
				}
				if statuses[fp] != StatusRefused {
					x[3], x[4] = max(x[3], s.found), max(x[4], earliest(s.first))
				}
			}
		}
		d := slices.Compare(x[:], rank[:])
		if d > 0 || d == 0 && rank != [5]Stamp{} && bytes.Compare(textKey(a), textKey(best)) > 0 {
			best, rank = a, x
		}
	}
	return best
}

// OwnAddress is an address of the owner (SYNC.md 6.9). It exists once the
// owner changed the address: the one left and the one taken.
type OwnAddress struct {
	// Taken is the latest time the owner took the address, nil for the
	// first address.
	Taken *Stamp
	Ext   Ext
}

func joinOwnAddress(a, b *OwnAddress) *OwnAddress {
	return &OwnAddress{Taken: maxStampPtr(a.Taken, b.Taken), Ext: joinExt(a.Ext, b.Ext)}
}

func (o *OwnAddress) maxStamp() Stamp { return max(ptrStamp(o.Taken), o.Ext.maxStamp()) }

// ownAddresses are the owner's addresses, the one taken last first.
func ownAddresses(s *State) []string {
	out := []string{}
	for a := range s.Addresses {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := ptrStamp(s.Addresses[out[i]].Taken), ptrStamp(s.Addresses[out[j]].Taken)
		return a > b || a == b && bytes.Compare(textKey(out[i]), textKey(out[j])) > 0
	})
	return out
}
