package devicesync

import (
	"encoding/hex"
	"fmt"
)

// CheckInvariants returns every safety invariant of SYNC.md section 7.4
// that the view of s (with vis) breaks. An empty result means all hold.
func CheckInvariants(state *State, vis Visible) []string {
	s := state.Filter(vis)
	var bad []string
	fail := func(addr, format string, args ...any) {
		bad = append(bad, addr+": "+fmt.Sprintf(format, args...))
	}
	p := peopleOf(s)
	analyses := p.analyze(s)
	for addr, a := range analyses {
		if addr != a.who.home() {
			continue
		}
		v := a.view

		// 1. A key compared in person is current over every key that was
		// not, and a vouched key over every key nobody vouched for.
		for _, k := range a.pending {
			if k.status == "positive" && a.current != nil &&
				((k.entry.scanCounts() && !a.current.entry.scanCounts()) || (k.vouched && !a.current.vouched)) {
				fail(addr, "current key %x beats a better vouched key %x", a.current.fp[:4], k.fp[:4])
			}
		}
		// 2. The latest in-person comparison, if nothing followed it and
		// it counts, leaves its key current and verified and nothing waits.
		if a.scanAt > 0 {
			var compared []*keyInfo
			later := false
			for _, k := range a.infos {
				switch {
				case k.entry.Person != nil && *k.entry.Person == a.scanAt:
					compared = append(compared, k)
				case k.activity >= a.scanAt:
					later = true
				}
			}
			if len(compared) == 1 && !later && compared[0].activity == a.scanAt && compared[0].entry.scanCounts() {
				if a.current != compared[0] || !a.view.Verified {
					fail(addr, "compared key %x is not current and verified", compared[0].fp[:4])
				}
				if len(a.pending) > 0 {
					fail(addr, "keys wait after a comparison that nothing followed")
				}
			}
		}
		// 3. A key compared in person is never refused or retired by a
		// decision that did not see the comparison; only a later
		// comparison of another key settles it.
		for fp, k := range a.infos {
			if k.entry.scanCounts() && (k.status == StatusRefused || k.status == StatusRetired) && k.activity >= a.scanAt {
				fail(addr, "key %x compared in person is %s", fp[:4], k.status)
			}
		}
		// 4. A block holds until a decision that saw it lifts it, and an
		// invitation answer never lifts it.
		blocked := false
		for _, x := range a.who.addrs {
			blocked = blocked || s.Contacts[x] != nil && s.Contacts[x].isBlocked()
		}
		if (blocked || a.byKeys) != (v.Relation == RelationBlocked) {
			fail(addr, "blocked %v, relation shown %s", blocked, v.Relation)
		}
		// 5. A warning shows exactly while a key waits; the current key
		// never waits.
		if v.Warning != (len(v.Pending) > 0) {
			fail(addr, "warning %v with %d pending keys", v.Warning, len(v.Pending))
		}
		for _, p := range v.Pending {
			if v.Keys[p] != StatusPending {
				fail(addr, "pending key %s has status %s", p[:8], v.Keys[p])
			}
			if p == v.Current {
				fail(addr, "the current key is pending")
			}
		}
		if v.Current != "" && v.Keys[v.Current] != StatusCurrent {
			fail(addr, "current key has status %s", v.Keys[v.Current])
		}
	}
	// 7. An address joins others only through a key that was trusted at it
	// and at one of them. The contact is shown at an address where its
	// current key was seen, if there is one. A key the owner refused or
	// retired at one address is not current where it was seen only later,
	// unless the owner decided for it there.
	for addr, a := range analyses {
		pl := p.places[addr]
		if len(a.who.addrs) > 1 {
			joined := false
			for _, other := range a.who.addrs {
				for fp := range pl.sights {
					joined = joined || other != addr && p.trusted(pl, fp) && p.trusted(p.places[other], fp)
				}
			}
			if !joined {
				fail(addr, "belongs to %s without a key trusted at both", a.view.Address)
			}
		}
		if a.current == nil {
			continue
		}
		fp := a.current.fp
		if a.current.observed && p.places[a.view.Address].sights[fp].first == 0 {
			fail(addr, "shown at %s, where the current key was never seen", a.view.Address)
		}
		for _, other := range p.places {
			if x, ok := other.sights[fp]; ok && x.first > 0 && a.current.observed && x.until() < a.current.first && a.current.verdict != VerdictAccept && !a.current.entry.scanCounts() && p.contacts[other.address] != a.who {
				fail(addr, "current key %x was refused or retired at %s before", fp[:4], other.address)
			}
		}
	}
	// 6. Only a letter of a contact, signed by a key the owner trusted
	// when it arrived, reaches the Mailbox.
	view := ViewOf(s, nil)
	for id, l := range s.Letters {
		if l.Deleted || l.Head == nil || l.Head.Type != TypeLetter {
			continue
		}
		lv, ok := view.Letter(id)
		// 8. Nothing a blocked person signs shows, from any address, but
		// for letters of another contact who had that key then.
		if ok && lv.Section != SectionHidden && l.Head.Sender != nil {
			if from := analyses[l.Head.From]; from != nil && from.blocked {
				fail(hex.EncodeToString(id[:]), "letter of a blocked contact in %s", lv.Section)
			}
			if lv.Warning && p.blockedKeys[*l.Head.Sender] {
				fail(hex.EncodeToString(id[:]), "letter of a blocked person in %s", lv.Section)
			}
		}
		if !ok || lv.Section != SectionMailbox {
			continue
		}
		a := analyses[l.Head.From]
		if a == nil || a.view.Relation != RelationContact || l.Head.Sender == nil || l.RevokedDevice {
			fail(hex.EncodeToString(id[:]), "letter in the Mailbox from a non-contact or without a trusted signer")
			continue
		}
		st := a.statuses[*l.Head.Sender]
		if st != StatusCurrent && (st != StatusRetired || l.Received == nil || *l.Received > a.retiredAt[*l.Head.Sender]) {
			fail(hex.EncodeToString(id[:]), "letter in the Mailbox from an untrusted key or a non-contact")
		}
	}
	return bad
}
