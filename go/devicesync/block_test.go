package devicesync

import (
	"testing"
)

// Blocking, unblocking and declining (SYNC.md 6.2, 6.6 and 7.3): a block
// keeps what came before it where it was and keeps later letters from
// showing; it deletes the person's requests, and "block and delete"
// deletes all of the person's letters; unblocking lifts the block and
// nothing else; declining deletes the requests and lifts no block.

const (
	oldSender = "friend@mail.test"
)

// receive stores a letter from addr signed by key, fetched at now.
func receive(t *testing.T, d *Replica, now Stamp, id, addr string, key Fingerprint) {
	t.Helper()
	d.ReceiveLetter(now, vEnv(id), letterHead(t, addr, key, 1, id))
}

// receiveOld stores an old email from addr.
func receiveOld(d *Replica, now Stamp, id, addr string) {
	d.ReceiveLetter(now, vEnv(id), parsedHead(vHead(TypeOldEmail, addr, "", "", id)))
}

// sectionOf is where d shows a letter, "" if it does not show it at all
// (deleted, or held for the delivery hour).
func sectionOf(d *Replica, id string) string {
	if l, ok := d.View().Letter(vEnv(id)); ok {
		return l.Section
	}
	return ""
}

func deleted(d *Replica, id string) bool {
	l := d.State.Letters[vEnv(id)]
	return l != nil && l.Deleted
}

func wantSections(t *testing.T, d *Replica, want map[string]string) {
	t.Helper()
	if bad := CheckInvariants(d.State, d.visible()); len(bad) > 0 {
		t.Fatalf("invariants: %v", bad)
	}
	for id, sec := range want {
		if got := sectionOf(d, id); got != sec {
			t.Errorf("letter %s is in %q, want %q", id, got, sec)
		}
	}
}

func relationOf(d *Replica, addr string) string {
	c, ok := d.View().Contact(addr)
	if !ok {
		return ""
	}
	return c.Relation
}

// A block keeps a contact's earlier letters in the Mailbox and keeps later
// ones from showing, and old email the same way in Old Email.
func TestBlockKeepsEarlierLetters(t *testing.T) {
	d := NewReplica()
	k := testKey("xenia")
	now := VectorTime
	receive(t, d, now, "M1", vX, k)
	d.SetRelation(now+minute, vX, RelationContact)
	receiveOld(d, now+2*minute, "O1", oldSender)
	d.SetRelation(now+3*minute, vX, RelationBlocked)
	d.SetRelation(now+4*minute, oldSender, RelationBlocked)
	receive(t, d, now+5*minute, "M2", vX, k)
	receiveOld(d, now+6*minute, "O2", oldSender)
	if rel := relationOf(d, vX); rel != RelationBlocked {
		t.Fatalf("relation %s, want blocked", rel)
	}
	wantSections(t, d, map[string]string{"M1": SectionMailbox, "M2": SectionHidden, "O1": SectionOldEmail, "O2": SectionHidden})
	if deleted(d, "M1") || deleted(d, "O1") {
		t.Fatal("a block deleted a letter of the Mailbox or Old Email")
	}
}

// A block deletes the person's requests, also one the device still holds
// for its delivery hour, and a doubtful letter of a contact that waits in
// Requests. Another person's letters are untouched.
func TestBlockDeletesRequests(t *testing.T) {
	d := NewReplica()
	kB, kX, kX2 := testKey("bob"), testKey("xenia"), testKey("xenia new")
	now := VectorTime
	receive(t, d, now, "R1", vB, kB)
	receive(t, d, now+minute, "R2", vB, kB)
	d.Hold(vEnv("R2"))
	receive(t, d, now+2*minute, "M1", vX, kX)
	d.SetRelation(now+3*minute, vX, RelationContact)
	receive(t, d, now+4*minute, "Q1", vX, kX2) // a changed key: Requests, with a warning
	receive(t, d, now+5*minute, "C1", vC, testKey("carol"))
	wantSections(t, d, map[string]string{"R1": SectionRequests, "R2": "", "M1": SectionMailbox, "Q1": SectionRequests, "C1": SectionRequests})

	d.SetRelation(now+6*minute, vB, RelationBlocked)
	if !deleted(d, "R1") || !deleted(d, "R2") {
		t.Fatal("blocking a stranger left a request of theirs")
	}
	d.SetRelation(now+7*minute, vX, RelationBlocked)
	if !deleted(d, "Q1") || deleted(d, "M1") {
		t.Fatal("blocking a contact must delete the letter in Requests and keep the one in the Mailbox")
	}
	wantSections(t, d, map[string]string{"M1": SectionMailbox, "C1": SectionRequests})
}

// A request signed by the key of a blocked person from another address is
// the person's too: the block deletes it, and hides a later one.
func TestBlockDeletesRequestsSignedByTheKey(t *testing.T) {
	d := NewReplica()
	kX, kC := testKey("xenia"), testKey("carol")
	now := VectorTime
	receive(t, d, now, "C1", vC, kC)
	receive(t, d, now+minute, "X1", vX, kX)
	receive(t, d, now+2*minute, "C2", vC, kX) // Xenia's key from Carol's address, where Carol's key came first
	wantSections(t, d, map[string]string{"C1": SectionRequests, "X1": SectionRequests, "C2": SectionRequests})
	d.SetRelation(now+3*minute, vX, RelationBlocked)
	if !deleted(d, "X1") || !deleted(d, "C2") || deleted(d, "C1") {
		t.Fatal("the block must delete Xenia's requests, from any address, and only hers")
	}
	receive(t, d, now+4*minute, "C3", vC, kX)
	wantSections(t, d, map[string]string{"C1": SectionRequests, "C3": SectionHidden})
}

// "Block and delete" deletes every letter of the person, in any section.
func TestBlockAndDelete(t *testing.T) {
	d := NewReplica()
	k := testKey("xenia")
	now := VectorTime
	receive(t, d, now, "M1", vX, k)
	d.SetRelation(now+minute, vX, RelationContact)
	receive(t, d, now+2*minute, "M2", vX, k)
	d.Hold(vEnv("M2"))
	receive(t, d, now+3*minute, "Q1", vX, testKey("xenia new"))
	receiveOld(d, now+4*minute, "O1", vX)
	receive(t, d, now+5*minute, "C1", vC, testKey("carol"))
	d.BlockAndDelete(now+6*minute, vX)
	for _, id := range []string{"M1", "M2", "Q1", "O1"} {
		if !deleted(d, id) {
			t.Errorf("letter %s of the person is not deleted", id)
		}
	}
	if relationOf(d, vX) != RelationBlocked {
		t.Fatal("not blocked")
	}
	wantSections(t, d, map[string]string{"C1": SectionRequests})
}

// Unblocking lifts the block and nothing else: a contact stays a contact,
// and a stranger stays undecided or declined.
func TestUnblockKeepsTheRelation(t *testing.T) {
	d := NewReplica()
	kX, kB, kC := testKey("xenia"), testKey("bob"), testKey("carol")
	now := VectorTime
	receive(t, d, now, "M1", vX, kX)
	d.SetRelation(now+minute, vX, RelationContact)
	d.SetRelation(now+2*minute, vX, RelationBlocked)
	receive(t, d, now+3*minute, "M2", vX, kX) // came while she was blocked
	d.Unblock(now+4*minute, vX)
	receive(t, d, now+5*minute, "M3", vX, kX)
	if rel := relationOf(d, vX); rel != RelationContact {
		t.Fatalf("relation after unblocking a contact: %s", rel)
	}
	wantSections(t, d, map[string]string{"M1": SectionMailbox, "M2": SectionMailbox, "M3": SectionMailbox})

	d.SetRelation(now+6*minute, vB, RelationBlocked)
	d.Unblock(now+7*minute, vB)
	receive(t, d, now+8*minute, "B1", vB, kB)
	if rel := relationOf(d, vB); rel != RelationNone {
		t.Fatalf("relation after unblocking a stranger: %s", rel)
	}
	d.SetRelation(now+9*minute, vC, RelationDeclined)
	d.SetRelation(now+10*minute, vC, RelationBlocked)
	d.Unblock(now+11*minute, vC)
	receive(t, d, now+12*minute, "C1", vC, kC)
	if rel := relationOf(d, vC); rel != RelationDeclined {
		t.Fatalf("relation after unblocking a declined person: %s", rel)
	}
	wantSections(t, d, map[string]string{"B1": SectionRequests, "C1": SectionRequests})
}

// Declining deletes every request of the person; later letters come to
// Requests again. It never lifts a block; accepting does.
func TestDecline(t *testing.T) {
	d := NewReplica()
	kB := testKey("bob")
	now := VectorTime
	receive(t, d, now, "R1", vB, kB)
	receive(t, d, now+minute, "R2", vB, kB)
	d.Hold(vEnv("R2"))
	d.SetRelation(now+2*minute, vB, RelationDeclined)
	if !deleted(d, "R1") || !deleted(d, "R2") {
		t.Fatal("declining left a request")
	}
	receive(t, d, now+3*minute, "R3", vB, kB)
	if rel := relationOf(d, vB); rel != RelationDeclined {
		t.Fatalf("relation %s, want declined", rel)
	}
	wantSections(t, d, map[string]string{"R3": SectionRequests})

	d.SetRelation(now+4*minute, vB, RelationBlocked)
	d.SetRelation(now+5*minute, vB, RelationDeclined)
	if rel := relationOf(d, vB); rel != RelationBlocked {
		t.Fatalf("declining lifted a block: %s", rel)
	}
	d.SetRelation(now+6*minute, vB, RelationContact)
	receive(t, d, now+7*minute, "R4", vB, kB)
	if rel := relationOf(d, vB); rel != RelationContact {
		t.Fatalf("accepting did not lift the block: %s", rel)
	}
	wantSections(t, d, map[string]string{"R4": SectionMailbox})
}

// Declining a contact deletes only what was in Requests before: the
// letters of the Mailbox move to Requests and stay.
func TestDeclineKeepsWhatWasNotARequest(t *testing.T) {
	d := NewReplica()
	k := testKey("xenia")
	now := VectorTime
	receive(t, d, now, "M1", vX, k)
	d.SetRelation(now+minute, vX, RelationContact)
	receive(t, d, now+2*minute, "Q1", vX, testKey("xenia new"))
	d.SetRelation(now+3*minute, vX, RelationDeclined)
	if deleted(d, "M1") || !deleted(d, "Q1") {
		t.Fatal("declining must delete the request and keep the letter that was in the Mailbox")
	}
	wantSections(t, d, map[string]string{"M1": SectionRequests})
}

// Which letters a block keeps depends on what the devices saw, not on
// their clocks: a letter the blocking device had seen stays, and one that
// a device stored after it learned of the block does not show, however
// far ahead or behind the clocks are.
func TestBlockDoesNotDependOnTheClocks(t *testing.T) {
	for _, skew := range []Stamp{0, 10 * minute, day, 365 * day} {
		ahead, right, behind := NewReplica(), NewReplica(), NewReplica()
		k := testKey("xenia")
		now := VectorTime + 2*365*day
		receive(t, ahead, now+skew, "M1", vX, k)
		ahead.SetRelation(now+skew+1, vX, RelationContact)
		right.SyncFrom(ahead.State)
		right.Deliver(now, afterEveryLetter)
		right.SetRelation(now+minute, vX, RelationBlocked)
		behind.SyncFrom(right.State)
		behind.Deliver(now-skew, afterEveryLetter)
		receive(t, behind, now-skew+2*minute, "M2", vX, k)
		for _, d := range []*Replica{ahead, right, behind} {
			d.SyncFrom(behind.State)
			d.SyncFrom(right.State)
			d.SyncFrom(ahead.State)
			d.Deliver(now, afterEveryLetter)
			wantSections(t, d, map[string]string{"M1": SectionMailbox, "M2": SectionHidden})
		}
	}
}

// A doubtful letter of a contact is deleted on its own: the contact, its
// relation and its other letters stay.
func TestDoubtfulLetterOfAContactIsDeletedAlone(t *testing.T) {
	d := NewReplica()
	k := testKey("xenia")
	now := VectorTime
	receive(t, d, now, "M1", vX, k)
	d.SetRelation(now+minute, vX, RelationContact)
	receive(t, d, now+2*minute, "Q1", vX, testKey("forger"))
	d.DeleteLetter(now+3*minute, vEnv("Q1"))
	receive(t, d, now+4*minute, "M2", vX, k)
	if rel := relationOf(d, vX); rel != RelationContact {
		t.Fatalf("relation %s", rel)
	}
	wantSections(t, d, map[string]string{"M1": SectionMailbox, "M2": SectionMailbox, "Q1": ""})
}

// A forged letter (SYNC.md 6.1): its head names no sender. It shows in
// Requests as forged, without photos, names no contact, shows no key and
// answers no invitation, even when it comes from a contact's address and
// carries a name and an invitation token.
func TestForgedLetterVouchesForNobody(t *testing.T) {
	d := NewReplica()
	k := testKey("xenia")
	now := VectorTime
	receive(t, d, now, "M1", vX, k)
	d.SetRelation(now+minute, vX, RelationContact)
	tok := vTok("I1")
	d.CreateInvitation(now+2*minute, tok, "")
	m := map[string]any{"type": TypeLetter, "content": vhash("content", "F"), "size": uint64(10), "from": vX,
		"to": vOwn, "written": uint64(VectorTime / 1000), "name": "Not Xenia", "token": tok[:]}
	tree, _ := decodeTree(enc(m))
	head, err := parseHead(tree)
	if err != nil {
		t.Fatal(err)
	}
	d.ReceiveLetter(now+3*minute, vEnv("F"), head)
	lv, ok := d.View().Letter(vEnv("F"))
	if !ok || lv.Section != SectionRequests || !lv.Forged || !lv.Warning || lv.Photos {
		t.Fatalf("forged letter shows as %+v", lv)
	}
	if d.TakeWriterName(now+4*minute, vEnv("F")) {
		t.Error("a forged letter named the contact")
	}
	cv, _ := d.View().Contact(vX)
	if cv.Name != "" || cv.InvitationMatched || len(cv.Keys) != 1 {
		t.Errorf("a forged letter changed the contact: %+v", cv)
	}
	if inv := d.State.Invitations[tok]; inv != nil && inv.Claim != nil {
		t.Error("a forged letter answered the invitation")
	}
	if lv, _ := d.View().Letter(vEnv("M1")); lv.Forged {
		t.Error("a letter with a sender shows as forged")
	}
}
