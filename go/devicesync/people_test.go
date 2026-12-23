package devicesync

import (
	"encoding/hex"
	"testing"
)

// Who a contact is, and where it is, when links, codes and letters name
// addresses that are not the person's (SYNC.md 6.8).

const (
	alice   = "alice@a.test"
	mallory = "mallory@b.test"
)

// letterHead is the head of a letter from an address, signed by key.
func letterHead(t *testing.T, from string, key Fingerprint, written uint64, label string) *LetterHead {
	t.Helper()
	m := map[string]any{"type": TypeLetter, "content": sha256Of([]byte(label)), "size": uint64(1), "from": from, "to": vOwn, "written": written, "sender": key[:]}
	tree, err := decodeTree(enc(m))
	if err != nil {
		t.Fatal(err)
	}
	h, err := parseHead(tree)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// metAlice is a device that has Alice as a named contact.
func metAlice(t *testing.T) (*Replica, Fingerprint) {
	t.Helper()
	d := NewReplica()
	kA := testKey("alice")
	d.ReceiveLetter(VectorTime, vEnv("A1"), letterHead(t, alice, kA, 1, "A1"))
	d.SetRelation(VectorTime+1, alice, RelationContact)
	d.Rename(VectorTime+2, alice, "Alice")
	return d, kA
}

func hexKey(fp Fingerprint) string { return hex.EncodeToString(fp[:]) }

// aliceAlone checks that Alice is one contact at her own address, with her
// key, and that her next letter reaches the Mailbox.
func aliceAlone(t *testing.T, d *Replica, kA Fingerprint, now Stamp) {
	t.Helper()
	if bad := CheckInvariants(d.State, d.visible()); len(bad) > 0 {
		t.Fatalf("invariants: %v", bad)
	}
	c, ok := d.View().Contact(alice)
	if !ok || c.Address != alice || len(c.FormerAddresses) > 0 || c.Current != hexKey(kA) || c.Name != "Alice" {
		t.Fatalf("Alice is shown as %+v", c)
	}
	d.ReceiveLetter(now, vEnv("A2"), letterHead(t, alice, kA, 2, "A2"))
	if l, _ := d.View().Letter(vEnv("A2")); l.Section != SectionMailbox {
		t.Fatalf("Alice's next letter is in %s", l.Section)
	}
}

// A link that names Mallory's address with Alice's key links nothing,
// whatever the owner decides at Mallory's address later: trusting the key
// her record shows, or keeping the key of the link.
func TestForgedLinkJoinsNothing(t *testing.T) {
	for _, keep := range []bool{false, true} {
		d, kA := metAlice(t)
		kM := testKey("mallory")
		now := VectorTime + 10
		d.OpenInvitation(now, mallory, kA, []byte("token"))
		d.SetRelation(now+1, mallory, RelationContact)
		d.Rename(now+2, mallory, "Bob")
		d.LookUp(now+3, mallory, kM)
		if keep {
			if err := d.KeepCurrent(now+4, mallory); err != nil {
				t.Fatal(err)
			}
		} else {
			d.TrustKey(now+4, mallory, kM)
		}
		if n := len(d.View().Contacts); n != 2 {
			t.Fatalf("keep %v: %d contacts", keep, n)
		}
		// Blocking "Bob" does not block Alice.
		d.SetRelation(now+5, mallory, RelationBlocked)
		aliceAlone(t, d, kA, now+6)
	}
}

// The same with a code shown in person.
func TestForgedCodeJoinsNothing(t *testing.T) {
	for _, trust := range []bool{false, true} {
		d, kA := metAlice(t)
		now := VectorTime + 10
		d.ScanInPerson(now, mallory, kA)
		d.Rename(now+1, mallory, "Bob")
		if trust {
			kM := testKey("mallory")
			d.LookUp(now+2, mallory, kM)
			d.TrustKey(now+3, mallory, kM)
		}
		if n := len(d.View().Contacts); n != 2 {
			t.Fatalf("trust %v: %d contacts", trust, n)
		}
		aliceAlone(t, d, kA, now+4)
	}
}

// A thief who writes from another address with Alice's key, whatever
// date the letter claims, does not move her contact: only a check that
// finds her old address no longer serving the key does.
func TestLetterAloneMovesNoContact(t *testing.T) {
	const thief = "thief@evil.test"
	d, kA := metAlice(t)
	now := VectorTime + 100
	d.ReceiveLetter(now, vEnv("T1"), letterHead(t, thief, kA, 4_000_000_000, "T1"))
	if c, _ := d.View().Contact(alice); c.Address != alice {
		t.Fatalf("after the thief's letter the contact is at %s", c.Address)
	}
	// The check finds Alice's address still serving her key.
	d.FindPerson(now+1, alice, kA)
	d.ReceiveLetter(now+2, vEnv("A2"), letterHead(t, alice, kA, 2, "A2"))
	if c, _ := d.View().Contact(alice); c.Address != alice {
		t.Fatalf("after the check the contact is at %s", c.Address)
	}
	// Alice really moves: her old address answers address-moved.
	const moved = "alice.new@b.test"
	d.ReceiveLetter(now+3, vEnv("A3"), letterHead(t, moved, kA, 3, "A3"))
	d.FindPerson(now+4, moved, kA)
	if c, _ := d.View().Contact(alice); c.Address != moved {
		t.Fatalf("after the move the contact is at %s", c.Address)
	}
}

// A blocked person moves, and the owner then refuses their key. The new
// address stays blocked, at the post office too, and so do its letters.
// The block deleted the request that came before it. Unblocking the new
// address lifts the block that caused it.
func TestRefusingABlockedKeyUnblocksNothing(t *testing.T) {
	const bob, moved = "bob@a.test", "bob.new@b.test"
	kB := testKey("bob")
	d := NewReplica()
	now := VectorTime
	d.ReceiveLetter(now, vEnv("B1"), letterHead(t, bob, kB, 1, "B1"))
	d.SetRelation(now+1, bob, RelationBlocked)
	d.ReceiveLetter(now+10, vEnv("B2"), letterHead(t, moved, kB, 2, "B2"))
	d.RefuseKey(now+20, bob, kB)
	d.ReceiveLetter(now+30, vEnv("B3"), letterHead(t, moved, kB, 3, "B3"))
	if bad := CheckInvariants(d.State, d.visible()); len(bad) > 0 {
		t.Fatalf("invariants: %v", bad)
	}
	v := d.View()
	for _, a := range []string{bob, moved} {
		if c, ok := v.Contact(a); !ok || c.Relation != RelationBlocked {
			t.Fatalf("%s is %+v after refusing the key of a blocked person", a, c)
		}
	}
	if l := d.State.Letters[vEnv("B1")]; !l.Deleted {
		t.Fatal("the block did not delete the request that came before it")
	}
	for _, id := range []string{"B2", "B3"} {
		if l, _ := v.Letter(vEnv(id)); l.Section != SectionHidden {
			t.Fatalf("letter %s of the blocked person is in %s", id, l.Section)
		}
	}
	d.Unblock(now+40, moved)
	v = d.View()
	for _, a := range []string{bob, moved} {
		if c, _ := v.Contact(a); c.Relation == RelationBlocked {
			t.Fatalf("%s is still blocked after unblocking %s", a, moved)
		}
	}
}
