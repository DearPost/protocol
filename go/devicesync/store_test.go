package devicesync

import (
	"math/rand/v2"
	"testing"
)

type peer struct {
	*Store
	clock   Stamp
	cursors map[[16]byte]Stamp
	skipped int
}

func newPeer(n byte) *peer {
	var id [16]byte
	id[0] = n
	return &peer{Store: NewStore(id), clock: VectorTime, cursors: map[[16]byte]Stamp{}}
}

func (p *peer) pull(from *peer) int {
	items, next := from.Changes(p.cursors[from.ID])
	in, skipped := JoinItems(NewState(), items)
	p.skipped += skipped
	p.Apply(p.clock, in)
	p.cursors[from.ID] = next
	return len(items)
}

func (p *peer) do(op func(r *Replica)) {
	r := &Replica{State: Join(NewState(), p.State), Hidden: map[EnvelopeID]bool{}}
	p.clock += minute
	op(r)
	p.Apply(p.clock, r.State)
}

// A cursor taken while a device's clock ran a year ahead still sees every
// change made after the clock was fixed, nothing is sent twice unless it
// changed, and the stores converge.
func TestStoreCursors(t *testing.T) {
	for seed := range uint64(200) {
		r := rand.New(rand.NewPCG(seed, 99))
		var peers []*peer
		for i := range 3 {
			peers = append(peers, newPeer(byte(i+1)))
		}
		peers[0].clock += 365 * day
		for step := range 120 {
			if step == 40 {
				peers[0].clock -= 365 * day // the clock is fixed
			}
			for _, p := range peers {
				p.clock += Stamp(1 + r.IntN(60_000))
			}
			p := peers[r.IntN(3)]
			switch r.IntN(3) {
			case 0:
				q := peers[r.IntN(3)]
				if q != p {
					p.pull(q)
				}
			default:
				p.Apply(p.clock, randState(r))
			}
		}
		// Two full rounds bring every store to the same state; a third
		// round sends nothing.
		for range 2 {
			for _, p := range peers {
				for _, q := range peers {
					if p != q {
						p.pull(q)
					}
				}
			}
		}
		for _, p := range peers {
			for _, q := range peers {
				if p != q {
					if n := p.pull(q); n != 0 {
						t.Fatalf("seed %d: %d items sent again", seed, n)
					}
				}
			}
			if !Equal(p.State, peers[0].State) {
				t.Fatalf("seed %d: stores differ", seed)
			}
		}
	}
}

func TestStoreClockFixedStillSends(t *testing.T) {
	var ida, idb [16]byte
	ida[0], idb[0] = 1, 2
	a := &peer{Store: NewStore(ida), clock: VectorTime + 365*day, cursors: map[[16]byte]Stamp{}}
	b := &peer{Store: NewStore(idb), clock: VectorTime, cursors: map[[16]byte]Stamp{}}
	ra := NewReplica()
	ra.Rename(a.clock, vX, "Ahead")
	a.Apply(a.clock, ra.State)
	if b.pull(a) != 1 {
		t.Fatal("first change not sent")
	}
	a.clock = VectorTime + minute // fixed
	ra.Rename(a.clock, vX, "Fixed")
	a.Apply(a.clock, ra.State)
	if n := b.pull(a); n != 1 {
		t.Fatalf("change after the clock fix: %d items sent, want 1", n)
	}
	if got := ViewOf(b.State, nil).Contacts[0].Name; got != "Fixed" {
		t.Fatalf("name %q", got)
	}
	if b.pull(a) != 0 {
		t.Fatal("unchanged item sent again")
	}
}

// An item that does not decode is skipped and the cursor moves past it:
// the items after it arrive, and it is not asked for again.
func TestUndecodableItemIsSkipped(t *testing.T) {
	a, b := newPeer(1), newPeer(2)
	a.do(func(r *Replica) { r.Rename(a.clock, vX, "Xenia") })
	a.High++
	a.items["bad"] = storedItem{data: []byte{0xa1, 0x61, 0x76, 0x02}, version: a.High}
	a.do(func(r *Replica) { r.Rename(a.clock, vB, "Bob") })
	if n := b.pull(a); n != 3 || b.skipped != 1 {
		t.Fatalf("%d items, %d skipped; want 3 and 1", n, b.skipped)
	}
	if got := len(ViewOf(b.State, nil).Contacts); got != 2 {
		t.Fatalf("%d contacts, want 2", got)
	}
	if n := b.pull(a); n != 0 {
		t.Fatalf("%d items sent again", n)
	}
}

// A phone fetched letters that no other device has yet, and is lost. The
// Mac applies every file of the phone before it revokes it, so its own
// files carry the letters, and a new phone that reads only the Mac's
// files after the revocation has them all.
func TestLettersSurviveRevocation(t *testing.T) {
	mac, lost, phone := newPeer(1), newPeer(2), newPeer(3)
	mac.do(func(r *Replica) { r.SetRelation(mac.clock, vX, RelationContact) })
	lost.pull(mac)
	for _, id := range []string{"L1", "L2"} {
		lost.do(func(r *Replica) { r.ReceiveLetter(lost.clock, vEnv(id), headOf(TypeLetter, vX, "K1", "", id)) })
	}
	mac.pull(lost) // before the revocation, never after
	phone.pull(mac)
	for _, id := range []string{"L1", "L2"} {
		if l := phone.State.Letters[vEnv(id)]; l == nil || l.Head == nil {
			t.Fatalf("letter %s lost with the revoked phone", id)
		}
	}
}
