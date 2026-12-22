package devicesync

import (
	"strings"
	"testing"
)

// nameHead is a letter head of type letter from address, signed by key,
// that carries the writer's name.
func nameHead(t *testing.T, label, from, key, name string) *LetterHead {
	t.Helper()
	fp := VectorKey(key)
	h, err := parseHead(mustTree(t, enc(map[string]any{
		"type": TypeLetter, "content": vhash("content", label), "size": uint64(1000),
		"from": from, "to": vOwn, "written": uint64(VectorTime / 1000), "sender": fp[:], "name": name,
	})))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func mustTree(t *testing.T, b []byte) any {
	t.Helper()
	tree, err := decodeTree(b)
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func TestOwnName(t *testing.T) {
	a, b := NewReplica(), NewReplica()
	if !a.SetOwnName(VectorTime, " Аня Петрова\n") || a.View().OwnName != "Аня Петрова" {
		t.Fatalf("own name %q", a.View().OwnName)
	}
	// A name that breaks the rules is never written.
	if a.SetOwnName(VectorTime+1, "Anna\u202eavortep") || a.SetOwnName(VectorTime+1, strings.Repeat("я", 65)) {
		t.Fatal("wrote a name that breaks the rules")
	}
	if a.View().OwnName != "Аня Петрова" {
		t.Fatalf("own name %q", a.View().OwnName)
	}

	// The name reaches the other devices at once, and the later choice
	// wins on every device.
	b.SyncFrom(a.State)
	if b.View().OwnName != "Аня Петрова" {
		t.Fatalf("synchronised own name %q", b.View().OwnName)
	}
	a.SetOwnName(VectorTime+3*minute, "Anna")
	b.SetOwnName(VectorTime+5*minute, "Anya")
	a.SyncFrom(b.State)
	b.SyncFrom(a.State)
	if a.View().OwnName != "Anya" || b.View().OwnName != "Anya" || !Equal(a.State, b.State) {
		t.Fatalf("own names %q and %q", a.View().OwnName, b.View().OwnName)
	}
	// "" removes it.
	a.SetOwnName(VectorTime+6*minute, "  ")
	if a.View().OwnName != "" {
		t.Fatalf("removed own name %q", a.View().OwnName)
	}

	// The settings item carries it as a register, next to the schedule.
	a.SetSchedule(VectorTime+7*minute, Daily(600))
	a.SetOwnName(VectorTime+8*minute, "張偉")
	data := EncodeState(a.State)
	back, err := DecodeState(data)
	if err != nil || !Equal(back, a.State) || ViewOf(back, nil).OwnName != "張偉" {
		t.Fatalf("round trip: %v", err)
	}
	for _, it := range EncodeItems(a.State) {
		one, err := DecodeItem(it)
		if err != nil || one.Settings == nil {
			continue
		}
		if one.Settings.Name == nil || one.Settings.Schedule == nil || len(one.Settings.Ext) != 0 {
			t.Fatalf("settings item %+v", one.Settings)
		}
	}

	// One a faulty device wrote counts as none.
	bad := NewState()
	bad.Settings = &Settings{Name: &LWW{T: VectorTime, V: enc(" Anna")}}
	if ViewOf(bad, nil).OwnName != "" {
		t.Fatal("a name that breaks the rules shows")
	}
	// A name that is not text is malformed.
	if _, err := DecodeItem(enc(map[string]any{"kind": KindSettings, "id": "", "value": map[string]any{"name": []any{uint64(VectorTime), uint64(5)}}})); err == nil {
		t.Fatal("decoded a name that is not text")
	}
}

func TestTakeWriterName(t *testing.T) {
	const anna = "anna@a.example"
	a := NewReplica()
	l1, l2 := vEnv("N1"), vEnv("N2")

	// A stranger's letter names nobody: the name stays in its head.
	a.ReceiveLetter(VectorTime, l1, nameHead(t, "N1", anna, "K1", "Аня Петрова"))
	if a.TakeWriterName(VectorTime+1, l1) {
		t.Fatal("a stranger took a name")
	}
	if c, ok := a.View().Contact(anna); ok && c.Name != "" {
		t.Fatalf("stranger named %q", c.Name)
	}
	if a.State.Letters[l1].Head.Name != "Аня Петрова" {
		t.Fatal("the head lost the name")
	}

	// The owner accepts the person: the contact takes the name once.
	a.SetRelation(VectorTime+2, anna, RelationContact)
	if !a.TakeWriterName(VectorTime+3, l1) {
		t.Fatal("the contact took no name")
	}
	if c, _ := a.View().Contact(anna); c.Name != "Аня Петрова" {
		t.Fatalf("contact name %q", c.Name)
	}

	// A later letter with another name renames nobody.
	a.ReceiveLetter(VectorTime+day, l2, nameHead(t, "N2", anna, "K1", "Anya"))
	if a.TakeWriterName(VectorTime+day+1, l2) {
		t.Fatal("a later letter renamed the contact")
	}
	if c, _ := a.View().Contact(anna); c.Name != "Аня Петрова" {
		t.Fatalf("contact name %q", c.Name)
	}
	// Nor does it rename a name the owner gave.
	a.Rename(VectorTime+day+2, anna, "Sister")
	if a.TakeWriterName(VectorTime+day+3, l2) {
		t.Fatal("a letter renamed the contact")
	}
	if c, _ := a.View().Contact(anna); c.Name != "Sister" {
		t.Fatalf("contact name %q", c.Name)
	}

	// Another device holds a letter it got by synchronisation until its
	// delivery hour, and names nobody with it before.
	const ben = "ben@b.example"
	l3 := vEnv("N3")
	b := NewReplica()
	b.LookUp(VectorTime, ben, VectorKey("K2"))
	b.SetRelation(VectorTime+1, ben, RelationContact)
	c := NewReplica()
	c.SyncFrom(b.State)
	b.ReceiveLetter(VectorTime+2, l3, nameHead(t, "N3", ben, "K2", "Ben"))
	c.SyncFrom(b.State)
	if c.TakeWriterName(VectorTime+3, l3) {
		t.Fatal("a held letter named the contact")
	}
	c.Deliver(0, afterEveryLetter)
	if !c.TakeWriterName(VectorTime+4, l3) {
		t.Fatal("the contact took no name at the delivery hour")
	}
	// The name reaches the device that fetched the letter, which then has
	// nothing left to take.
	b.SyncFrom(c.State)
	if cv, _ := b.View().Contact(ben); cv.Name != "Ben" || b.TakeWriterName(VectorTime+5, l3) {
		t.Fatalf("contact name %q on the other device", cv.Name)
	}

	// A letter from a contact's address signed by a key the owner does not
	// trust goes to Requests and names nobody.
	const carol = "carol@c.example"
	l4 := vEnv("N4")
	d := NewReplica()
	d.LookUp(VectorTime, carol, VectorKey("K3"))
	d.SetRelation(VectorTime+1, carol, RelationContact)
	d.ReceiveLetter(VectorTime+2, l4, nameHead(t, "N4", carol, "K4", "Not Carol"))
	if lv, _ := d.View().Letter(l4); lv.Section != SectionRequests || d.TakeWriterName(VectorTime+3, l4) {
		t.Fatalf("an untrusted letter named the contact: %+v", lv)
	}

	// A name that breaks the rules names nobody.
	const dan = "dan@d.example"
	l5 := vEnv("N5")
	e := NewReplica()
	e.LookUp(VectorTime, dan, VectorKey("K5"))
	e.SetRelation(VectorTime+1, dan, RelationContact)
	e.ReceiveLetter(VectorTime+2, l5, nameHead(t, "N5", dan, "K5", "Dan\u202e"))
	if e.TakeWriterName(VectorTime+3, l5) {
		t.Fatal("a name that breaks the rules named the contact")
	}
}

// A device of an earlier version writes the head without the name; where
// both heads meet, that one holds, and the letter shows without the name.
func TestHeadWithoutNameHolds(t *testing.T) {
	id := vEnv("N6")
	withName := nameHead(t, "N6", vX, "K1", "Xenia")
	plain := nameHead(t, "N6", vX, "K1", "Xenia")
	tree := mustTree(t, plain.Raw).(map[any]any)
	delete(tree, "name")
	plain, err := parseHead(mustTree(t, enc(tree)))
	if err != nil {
		t.Fatal(err)
	}
	a, b := NewReplica(), NewReplica()
	a.ReceiveLetter(VectorTime, id, withName)
	b.ReceiveLetter(VectorTime, id, plain)
	a.SyncFrom(b.State)
	b.SyncFrom(a.State)
	if !Equal(a.State, b.State) || a.State.Letters[id].Head.Name != "" {
		t.Fatalf("heads %q and %q", a.State.Letters[id].Head.Name, b.State.Letters[id].Head.Name)
	}
}
