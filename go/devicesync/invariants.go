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
	addrs := map[string]bool{}
	for a := range s.Contacts {
		addrs[a] = true
	}
	for _, inv := range s.Invitations {
		if inv.Claim != nil {
			addrs[inv.Claim.Address] = true
		}
	}
	analyses := map[string]*analysis{}
	for addr := range addrs {
		a := analyze(s, addr, s.Contacts[addr])
		v := a.view
		analyses[addr] = a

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
		if c := s.Contacts[addr]; c != nil && c.isBlocked() != (v.Relation == RelationBlocked) {
			fail(addr, "blocked %v, relation shown %s", c.isBlocked(), v.Relation)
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
	// 6. Only a letter of a contact, signed by a key the owner trusted
	// when it arrived, reaches the Mailbox.
	view := ViewOf(s, nil)
	for id, l := range s.Letters {
		if l.Deleted || l.Head == nil || l.Head.Type != TypeLetter {
			continue
		}
		lv, ok := view.Letter(id)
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
