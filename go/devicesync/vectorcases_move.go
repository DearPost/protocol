package devicesync

// People who change the address (SYNC.md 6.8) and the owner's own change
// (SYNC.md 6.9).

const (
	vX2 = "xenia@letters.example"
	vX3 = "xenia.x@b.test"
	vM  = "mallory@b.test"
)

func (b *sb) found(dev int, addr, key string) { b.keyOp("found", dev, addr, key) }

func (b *sb) take(dev int, left, to string) {
	b.step(Step{Op: "take_address", Device: dev, Left: left, Address: to})
}

// meet: the device receives Xenia's first letter, and the owner accepts
// and names her.
func (b *sb) meet(dev int) {
	b.receive(dev, "L1", vX, "K1", false)
	b.rel(dev, vX, RelationContact)
	b.rename(dev, vX, "Xenia")
}

func (m MustContact) at(present string, former ...string) MustContact {
	m.Now = present
	if former == nil {
		former = []string{}
	}
	m.Former = &former
	return m
}

func moveScenarios() []ScenarioCase {
	var out []ScenarioCase
	add := func(name, covers, notes string, devices int, run func(b *sb)) {
		b := scenario(name, covers, notes, devices)
		run(b)
		b.c.Converge = true
		out = append(out, b.c)
	}
	section := func(id, section string, warning bool) MustLetter {
		return MustLetter{ID: vEnv(id), Section: section, Warning: &warning}
	}
	xenia := MustContact{Address: vX, Name: ptrS("Xenia"), Relation: RelationContact, Current: cur("K1"), Warning: ptrB(false)}

	add("move-follows-the-person", "6.8", "Xenia left her address. One device looks it up to send a letter, follows the pointer and finds her key at the new one. Name, relation and letters stay hers on both devices, and letters from either address are trusted.", 2, func(b *sb) {
		b.meet(0)
		b.syncAll()
		b.found(0, vX2, "K1")
		b.receive(1, "L2", vX2, "K1", false)
		b.receive(0, "L3", vX, "K1", false)
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{xenia.at(vX2, vX)}, Letters: []MustLetter{section("L1", SectionMailbox, false), section("L2", SectionMailbox, false), section("L3", SectionMailbox, false)}})
	})
	add("move-learned-on-each-device", "6.8", "Two devices that do not reach each other learn of the same change, one from a pointer and one from a letter. Nothing is doubled when they meet.", 2, func(b *sb) {
		b.meet(0)
		b.syncAll()
		b.found(0, vX2, "K1")
		b.receive(1, "L2", vX2, "K1", false)
		b.found(1, vX2, "K1")
		b.expect(0, contactMust(xenia.at(vX2, vX)))
		b.expect(1, contactMust(xenia.at(vX2, vX)))
		b.syncAll()
		b.expectAll(contactMust(xenia.at(vX2, vX)))
	})
	add("move-twice-and-a-late-letter", "6.8", "Xenia moved twice. One device followed the first change; another was off and finds her at the third address at once. A letter she wrote from the second address arrives last: the check it causes leads to the third, so it changes nothing.", 2, func(b *sb) {
		b.meet(0)
		b.syncAll()
		b.found(0, vX2, "K1")
		b.found(1, vX3, "K1")
		b.receive(1, "L2", vX2, "K1", false)
		b.expect(1, contactMust(xenia.at(vX3, vX, vX2)))
		b.syncAll()
		b.expectAll(contactMust(xenia.at(vX3, vX, vX2)))
	})
	add("move-back", "6.8", "Xenia takes her first address back. The latest check says where she is, although that address is the one known longest.", 3, func(b *sb) {
		b.meet(0)
		b.syncAll()
		b.found(0, vX2, "K1")
		b.sync(0, 1)
		b.found(1, vX, "K1")
		b.syncAll()
		b.expectAll(contactMust(xenia.at(vX, vX2)))
	})
	add("move-checked-with-a-wrong-clock", "5.1; 6.8", "The device that finds the second address has a clock a year ahead. The check another device makes after synchronising is later still.", 2, func(b *sb) {
		b.skew[0] = 365 * int64(day)
		b.meet(0)
		b.syncAll()
		b.found(0, vX2, "K1")
		b.syncAll()
		b.found(1, vX3, "K1")
		b.syncAll()
		b.expectAll(contactMust(xenia.at(vX3, vX, vX2)))
	})
	add("move-and-decisions-made-without-knowing", "6.6; 6.8", "While one device follows Xenia to the new address, the owner renames her and compares her safety code on another that knows only the old one. Both hold for the contact at the new address.", 2, func(b *sb) {
		b.meet(0)
		b.syncAll()
		b.found(0, vX2, "K1")
		b.rename(1, vX, "Ksenia")
		b.keyOp("scan", 1, vX, "K1")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX2, Name: ptrS("Ksenia"), Relation: RelationContact, Current: cur("K1"), Verified: ptrB(true), Warning: ptrB(false)}.at(vX2, vX)))
	})
	add("move-does-not-lift-a-block", "6.2; 6.8; 7.4", "The owner blocks Xenia on a device that does not know she moved, and renames her on one that does. She stays blocked at both addresses. Accepting her again later on one device lifts every block it holds for her.", 2, func(b *sb) {
		b.meet(0)
		b.syncAll()
		b.rel(1, vX, RelationBlocked)
		b.found(0, vX2, "K1")
		b.rename(0, vX2, "Xenia M.")
		b.receive(0, "L2", vX2, "K1", false)
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{MustContact{Address: vX, Name: ptrS("Xenia M."), Relation: RelationBlocked}.at(vX2, vX)}, Letters: []MustLetter{{ID: vEnv("L2"), Section: SectionHidden}}})
		b.rel(1, vX2, RelationBlocked)
		b.rel(1, vX2, RelationContact)
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{MustContact{Address: vX, Relation: RelationContact}.at(vX2, vX)}, Letters: []MustLetter{section("L2", SectionMailbox, false)}})
	})
	add("move-of-a-blocked-person", "6.8; 7.3", "Xenia is blocked and writes from a new address. The identity key is the same, so the letter does not show on any device, also on one that learns of the block later. A letter that never shows causes no check, so the contact stays where it was.", 2, func(b *sb) {
		b.meet(0)
		b.syncAll()
		b.rel(0, vX, RelationBlocked)
		b.receive(0, "L2", vX2, "K1", false)
		b.receive(1, "L2", vX2, "K1", false)
		b.expect(0, &Must{Contacts: []MustContact{MustContact{Address: vX, Relation: RelationBlocked}.at(vX, vX2)}, Letters: []MustLetter{{ID: vEnv("L2"), Section: SectionHidden}}})
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{MustContact{Address: vX, Relation: RelationBlocked}.at(vX, vX2)}, Letters: []MustLetter{{ID: vEnv("L2"), Section: SectionHidden}}})
	})
	add("move-under-another-key", "6.8", "A letter from another address says nothing about Xenia if another key signed it: it is a stranger's, and her contact stays as it is.", 2, func(b *sb) {
		b.meet(0)
		b.receive(0, "L2", vX2, "F1", false)
		b.found(0, vX2, "F1")
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{xenia.at(vX), MustContact{Address: vX2, Relation: RelationNone, Name: ptrS(""), Current: cur("F1")}.at(vX2)}, Letters: []MustLetter{section("L2", SectionRequests, false)}})
	})
	add("move-under-a-refused-key", "6.8; 7.2", "The post office of Xenia's address showed another key, and the owner refused it. A letter signed by that key from another address is neither hers nor trusted there.", 2, func(b *sb) {
		b.meet(0)
		b.keyOp("lookup", 0, vX, "F1")
		b.keyOp("refuse", 0, vX, "F1")
		b.receive(1, "L2", vM, "F1", false)
		b.found(1, vM, "F1")
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{xenia.at(vX), MustContact{Address: vM, Relation: RelationNone, Current: cur(""), Keys: ks(map[string]string{"F1": StatusRefused})}.at(vM)}, Letters: []MustLetter{section("L2", SectionRequests, true)}})
	})
	add("a-thief-writes-with-the-persons-key", "6.6; 6.8; 7.3", "Xenia's phone is stolen, and the thief writes from another address with her key before she can replace it. The key is hers, so the address joins her contact; but the check the letter causes finds her key still live at her own address, so letters still go there. When she tells the owner, the owner says that the address is not hers and blocks it, and trusts her new key. Her name, relation and letters stay; the thief's letter, now a request from a stranger, is deleted with the block.", 2, func(b *sb) {
		b.meet(0)
		b.syncAll()
		b.receive(1, "L2", vM, "K1", false)
		b.found(1, vX, "K1")
		b.expect(1, &Must{Contacts: []MustContact{MustContact{Address: vX, Name: ptrS("Xenia"), Relation: RelationContact, Current: cur("K1")}.at(vX, vM)}, Letters: []MustLetter{section("L2", SectionMailbox, false)}})
		b.step(Step{Op: "separate", Device: 1, Address: vM})
		b.rel(1, vM, RelationBlocked)
		b.expect(1, &Must{Contacts: []MustContact{xenia.at(vX), MustContact{Address: vM, Relation: RelationBlocked, Current: cur(""), Keys: ks(map[string]string{"K1": StatusRefused})}.at(vM)}, Letters: []MustLetter{{ID: vEnv("L2"), Absent: true}}})
		b.keyOp("lookup", 0, vX, "K2")
		b.keyOp("trust", 0, vX, "K2")
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{MustContact{Address: vX, Name: ptrS("Xenia"), Relation: RelationContact, Current: cur("K2"), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired})}.at(vX), MustContact{Address: vM, Relation: RelationBlocked}.at(vM)}, Letters: []MustLetter{section("L1", SectionMailbox, false), {ID: vEnv("L2"), Absent: true}}})
	})
	add("move-by-a-lost-phone", "6.8; 7.2", "Xenia lost everything and got a new key, which the owner trusts. Later the old key signs a letter from a new address: it shows with a warning, is not hers, and blocking its sender deletes it and does not block her.", 2, func(b *sb) {
		b.meet(0)
		b.keyOp("lookup", 0, vX, "K2")
		b.keyOp("trust", 0, vX, "K2")
		b.syncAll()
		b.receive(1, "L2", vM, "K1", false)
		b.found(1, vM, "K1")
		b.expect(1, &Must{Contacts: []MustContact{{Address: vM, Relation: RelationNone, Current: cur(""), Keys: ks(map[string]string{"K1": StatusRetired})}}, Letters: []MustLetter{section("L2", SectionRequests, true)}})
		b.rel(1, vM, RelationBlocked)
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{MustContact{Address: vX, Name: ptrS("Xenia"), Relation: RelationContact, Current: cur("K2")}.at(vX), MustContact{Address: vM, Relation: RelationBlocked}.at(vM)}, Letters: []MustLetter{{ID: vEnv("L2"), Absent: true}, section("L1", SectionMailbox, false)}})
	})
	add("move-then-a-new-key-then-move", "6.8", "Xenia moves, then gets a new key at the new address, which the owner trusts on one device, then moves again with it. Another device sees only the beginning and the end. One contact with three addresses.", 2, func(b *sb) {
		b.meet(0)
		b.syncAll()
		b.found(0, vX2, "K1")
		b.keyOp("lookup", 0, vX2, "K2")
		b.keyOp("trust", 0, vX2, "K2")
		b.found(0, vX3, "K2")
		b.receive(1, "L2", vX3, "K2", false)
		b.expect(1, contactMust(xenia.at(vX), MustContact{Address: vX3, Relation: RelationNone, Current: cur("K2")}.at(vX3)))
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{MustContact{Address: vX, Name: ptrS("Xenia"), Relation: RelationContact, Current: cur("K2"), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired})}.at(vX3, vX, vX2)}, Letters: []MustLetter{section("L1", SectionMailbox, false), section("L2", SectionMailbox, false)}})
	})
	add("move-waits-for-a-new-key", "6.8; 7.2", "At the new address a key waits that the owner has not decided about, and it moves on. The contact does not follow a key that waits; after the owner trusts it, it does.", 2, func(b *sb) {
		b.meet(0)
		b.found(0, vX2, "K1")
		b.keyOp("lookup", 0, vX2, "K2")
		b.found(0, vX3, "K2")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})}.at(vX2, vX)))
		b.keyOp("trust", 1, vX2, "K2")
		b.found(1, vX3, "K2")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Name: ptrS("Xenia"), Current: cur("K2"), Warning: ptrB(false)}.at(vX3, vX, vX2)))
	})
	add("move-ends-at-a-new-key", "6.8", "Xenia moved and lost everything there, so the pointer leads to an address with a key the owner does not know. The letter is not sent; the key waits at the contact. After the owner trusts it she is one contact at the new address, also on the device that had met the new key there as a stranger's.", 2, func(b *sb) {
		b.meet(0)
		b.receive(1, "L2", vX2, "K2", false)
		b.keyOp("lookup", 0, vX, "K2")
		b.keyOp("lookup", 0, vX2, "K2")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Name: ptrS("Xenia"), Relation: RelationContact, Current: cur("K1"), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})}.at(vX), MustContact{Address: vX2, Relation: RelationNone, Current: cur("K2")}.at(vX2)))
		b.keyOp("trust", 1, vX, "K2")
		b.found(1, vX2, "K2")
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{MustContact{Address: vX, Name: ptrS("Xenia"), Relation: RelationContact, Current: cur("K2"), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired})}.at(vX2, vX)}, Letters: []MustLetter{section("L1", SectionMailbox, false), section("L2", SectionMailbox, false)}})
	})
	add("two-contacts-are-one-person", "6.8", "Xenia lost everything and registered a new address with a new key; nothing leads from the old one to it. When they meet, the owner compares her code and says that she is the contact from before. Trusting the new key at the old contact makes them one.", 2, func(b *sb) {
		b.meet(0)
		b.keyOp("lookup", 1, vX2, "K2")
		b.keyOp("scan", 1, vX2, "K2")
		b.syncAll()
		b.expectAll(contactMust(xenia.at(vX), MustContact{Address: vX2, Relation: RelationNone, Current: cur("K2"), Verified: ptrB(true)}.at(vX2)))
		b.keyOp("trust", 1, vX, "K2")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Name: ptrS("Xenia"), Relation: RelationContact, Current: cur("K2"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired})}.at(vX2, vX)))
	})
	add("move-past-a-refused-key", "6.8", "A key the owner refused elsewhere was the first one seen at the address Xenia moves to. It does not count as the first there, so nothing holds her back.", 2, func(b *sb) {
		b.meet(0)
		b.keyOp("lookup", 0, vM, "F1")
		b.keyOp("refuse", 0, vM, "F1")
		b.syncAll()
		b.keyOp("lookup", 1, vX2, "F1")
		b.found(1, vX2, "K1")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Name: ptrS("Xenia"), Relation: RelationContact, Current: cur("K1"), Warning: ptrB(false), Keys: ks(map[string]string{"F1": StatusRefused})}.at(vX2, vX)))
	})
	add("move-to-a-post-office-that-lies", "6.8; 7.2", "One device had looked up the new address before and got a false key; another follows Xenia there under her own. Her contact keeps her key and is not taken over by the false one. After the owner refuses that key at the new address, she is one contact there.", 2, func(b *sb) {
		b.keyOp("lookup", 1, vX2, "F1")
		b.meet(0)
		b.found(0, vX2, "K1")
		b.expect(0, contactMust(xenia.at(vX2, vX)))
		b.syncAll()
		b.expectAll(contactMust(xenia.at(vX), MustContact{Address: vX2, Relation: RelationNone, Current: cur("F1"), Warning: ptrB(true), Keys: ks(map[string]string{"K1": StatusPending})}.at(vX2)))
		b.keyOp("trust", 1, vX2, "K1")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Name: ptrS("Xenia"), Relation: RelationContact, Current: cur("K1"), Warning: ptrB(false), Keys: ks(map[string]string{"F1": StatusRetired})}.at(vX2, vX)))
	})
	add("move-from-a-post-office-that-lies", "6.8; 7.2", "The post office of Xenia's address shows a device that does not know her yet a false key and a pointer to Mallory's address under it. Another device knows her. After they meet, her key stays the current one, with a warning, and Mallory is nobody's new address.", 2, func(b *sb) {
		b.meet(0)
		b.keyOp("lookup", 1, vX, "F1")
		b.found(1, vM, "F1")
		b.expect(1, contactMust(MustContact{Address: vX, Current: cur("F1")}.at(vM, vX)))
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Name: ptrS("Xenia"), Current: cur("K1"), Warning: ptrB(true), Keys: ks(map[string]string{"F1": StatusPending})}.at(vX), MustContact{Address: vM, Name: ptrS(""), Relation: RelationNone, Current: cur("F1")}.at(vM)))
	})
	add("one-person-met-at-two-addresses", "6.8", "The owner met Xenia at one address on the phone and at her new one on the Mac. The same key at both makes her one contact; the later name and relation hold. Until a check finds her elsewhere, letters go to the address where her key was seen first.", 2, func(b *sb) {
		b.meet(0)
		b.receive(1, "L2", vX2, "K1", false)
		b.rel(1, vX2, RelationContact)
		b.rename(1, vX2, "Ksenia")
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Name: ptrS("Ksenia"), Relation: RelationContact, Current: cur("K1")}.at(vX, vX2)))
	})
	add("move-waits-for-the-delivery-hour", "6.8; 7.1", "A letter from the new address travels to a device whose delivery hour has not come. That device checks where Xenia is only once the letter shows: her old address answers that she moved, and the contact follows her.", 2, func(b *sb) {
		b.meet(0)
		b.syncAll()
		b.receive(0, "L2", vX2, "K1", false)
		b.syncHeld(0, 1)
		b.expect(1, &Must{Contacts: []MustContact{xenia.at(vX)}, Letters: []MustLetter{{ID: vEnv("L2"), Absent: true}}})
		b.deliver(1)
		b.expect(1, &Must{Contacts: []MustContact{xenia.at(vX, vX2)}, Letters: []MustLetter{section("L2", SectionMailbox, false)}})
		b.found(1, vX2, "K1")
		b.expect(1, contactMust(xenia.at(vX2, vX)))
		b.syncAll()
		b.expectAll(contactMust(xenia.at(vX2, vX)))
	})
	add("unblocking-lifts-a-block-behind-a-held-letter", "6.6; 6.8; 7.1", "One device knows Xenia's new address from a letter and blocks her at both. On the other the letter is held, so it shows only the old address. Unblocking her there lifts both blocks: she is not blocked again when the letter's hour comes.", 2, func(b *sb) {
		b.meet(0)
		b.syncAll()
		b.receive(0, "L2", vX2, "K1", false)
		b.rel(0, vX, RelationBlocked)
		b.syncHeld(0, 1)
		b.rel(1, vX, RelationContact)
		b.deliver(1)
		b.expect(1, contactMust(xenia.at(vX, vX2)))
		b.syncAll()
		b.expectAll(contactMust(xenia.at(vX, vX2)))
	})
	add("a-link-with-the-new-address-and-a-new-key", "6.6; 6.8", "Xenia moved, then lost everything, and sends the owner a link with her new address and new key. The device opens it once a lookup of the address returned that key. The link vouches for the key, the old one waits; the owner keeps the new one. She stays one contact at the new address.", 2, func(b *sb) {
		b.meet(0)
		b.found(0, vX2, "K1")
		b.keyOp("lookup", 0, vX2, "K2")
		b.step(Step{Op: "open_invitation", Device: 0, Address: vX2, Key: keyp("K2"), Token: vhash("answer", "X")[:16]})
		b.expect(0, contactMust(MustContact{Address: vX, Name: ptrS("Xenia"), Current: cur("K2"), Awaiting: ptrB(false), InvitationMatched: ptrB(true), Warning: ptrB(true)}.at(vX2, vX)))
		b.step(Step{Op: "keep", Device: 0, Address: vX})
		b.syncAll()
		b.expectAll(contactMust(MustContact{Address: vX, Name: ptrS("Xenia"), Relation: RelationContact, Current: cur("K2"), Warning: ptrB(false)}.at(vX2, vX)))
	})
	add("a-link-that-names-another-address", "6.8", "Mallory sends the owner a link that names her own address with Xenia's key, and the owner adds the address as a contact. The key was never seen at Mallory's address, so it links nothing there, whatever the owner decides: after the owner trusts the key that Mallory's record shows, they are still two contacts.", 2, func(b *sb) {
		b.meet(0)
		b.syncAll()
		b.step(Step{Op: "open_invitation", Device: 1, Address: vM, Key: keyp("K1"), Token: vhash("answer", "M")[:16]})
		b.rel(1, vM, RelationContact)
		b.rename(1, vM, "Bob")
		b.keyOp("lookup", 1, vM, "F1")
		b.keyOp("trust", 1, vM, "F1")
		b.syncAll()
		b.expectAll(contactMust(xenia.at(vX), MustContact{Address: vM, Name: ptrS("Bob"), Relation: RelationContact, Current: cur("F1"), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRetired})}.at(vM)))
	})
	add("a-code-that-names-another-address", "6.8", "The same with a safety code that names Mallory's address with Xenia's key: it links nothing.", 1, func(b *sb) {
		b.meet(0)
		b.keyOp("scan", 0, vM, "K1")
		b.rename(0, vM, "Bob")
		b.expect(0, contactMust(xenia.at(vX), MustContact{Address: vM, Name: ptrS("Bob"), Current: cur("K1"), Verified: ptrB(true)}.at(vM)))
		b.keyOp("lookup", 0, vM, "F1")
		b.keyOp("trust", 0, vM, "F1")
		b.expect(0, contactMust(xenia.at(vX), MustContact{Address: vM, Name: ptrS("Bob"), Current: cur("F1"), Keys: ks(map[string]string{"K1": StatusRetired})}.at(vM)))
	})
	add("refusing-the-key-of-a-blocked-person", "6.8; 7.3", "Xenia is blocked and writes from a new address. The owner then refuses her key, which splits the addresses. Her new address stays blocked: every letter from it is signed by a key that wrote from her blocked address. Unblocking it lifts the block it came from too, and nothing else: her old address is the contact it was, and every letter is in Requests, signed by the key the owner refused.", 1, func(b *sb) {
		b.meet(0)
		b.rel(0, vX, RelationBlocked)
		b.receive(0, "L2", vX2, "K1", false)
		b.keyOp("refuse", 0, vX, "K1")
		b.receive(0, "L3", vX2, "K1", false)
		b.expect(0, &Must{Contacts: []MustContact{MustContact{Address: vX, Relation: RelationBlocked}.at(vX), MustContact{Address: vX2, Relation: RelationBlocked, Current: cur("")}.at(vX2)},
			Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionHidden}, {ID: vEnv("L2"), Section: SectionHidden}, {ID: vEnv("L3"), Section: SectionHidden}}})
		b.unblock(0, vX2)
		b.expect(0, &Must{Contacts: []MustContact{MustContact{Address: vX, Relation: RelationContact}.at(vX), MustContact{Address: vX2, Relation: RelationNone}.at(vX2)},
			Letters: []MustLetter{section("L1", SectionRequests, true), section("L2", SectionRequests, true), section("L3", SectionRequests, true)}})
	})
	add("the-key-of-a-blocked-thief", "6.8; 7.3", "The owner separated and blocked the address a thief wrote from with Xenia's old key: the block deletes the thief's letter, a request once the address is not hers. Her own letters from before keep showing; a letter the old key signs from yet another address is hidden.", 1, func(b *sb) {
		b.meet(0)
		b.receive(0, "L2", vM, "K1", false)
		b.step(Step{Op: "separate", Device: 0, Address: vM})
		b.rel(0, vM, RelationBlocked)
		b.keyOp("lookup", 0, vX, "K2")
		b.keyOp("trust", 0, vX, "K2")
		b.receive(0, "L3", vX3, "K1", false)
		b.expect(0, &Must{Contacts: []MustContact{MustContact{Address: vX, Name: ptrS("Xenia"), Relation: RelationContact, Current: cur("K2")}.at(vX)},
			Letters: []MustLetter{section("L1", SectionMailbox, false), {ID: vEnv("L2"), Absent: true}, {ID: vEnv("L3"), Section: SectionHidden}}})
	})
	add("the-owner-changes-the-address", "6.9", "The owner takes another address, then a third, then the first one back, each on another device, and each device tells the others. Every device knows all of them, the present one first.", 3, func(b *sb) {
		const second, third = "owner@letters.example", "owner.o@mail.example"
		b.take(0, vOwn, second)
		b.expect(0, &Must{OwnAddresses: []string{second, vOwn}})
		b.sync(0, 1)
		b.take(1, second, third)
		b.sync(1, 2)
		b.expect(2, &Must{OwnAddresses: []string{third, second, vOwn}})
		b.take(2, third, vOwn)
		b.syncAll()
		b.expectAll(&Must{OwnAddresses: []string{vOwn, third, second}})
	})
	return out
}

func moveMerges() []MergeCase {
	first := func(n int) *KeyEntry { return &KeyEntry{Look: sAt(n)} }
	found := func(look, n int) *KeyEntry { return &KeyEntry{Look: sAt(look), Found: sAt(n)} }
	one := func(addr string, c *Contact) func(*State) { return withContact(addr, c) }
	own := func(addr string, n int) func(*State) {
		return func(s *State) {
			s.Addresses[addr] = &OwnAddress{}
			if n > 0 {
				s.Addresses[addr].Taken = sAt(n)
			}
		}
	}
	return []MergeCase{
		mergeCase("found-latest-check-wins", "5.4; 6.8", "Both devices found Xenia at each address, at different times: the latest check of all says where she is.",
			vstate(one(vX, &Contact{Keys: keys(map[string]*KeyEntry{"K1": found(1, 2)})}), one(vX2, &Contact{Keys: keys(map[string]*KeyEntry{"K1": found(3, 9)})})),
			vstate(one(vX, &Contact{Keys: keys(map[string]*KeyEntry{"K1": found(4, 8)})}), one(vX2, &Contact{Keys: keys(map[string]*KeyEntry{"K1": found(2, 3)})})),
			contactMust(MustContact{Address: vX, Current: cur("K1")}.at(vX2, vX))),
		mergeCase("seen-before-the-owner-moved-away-from-the-key", "6.8", "One device saw K1 at the new address at minute 5; on another the owner replaced K1 with K2 at minute 6 without knowing the address. It was hers while K1 was: one contact, and K1 is retired at both.",
			vstate(one(vX, &Contact{Name: name(1, "Xenia"), Keys: keys(map[string]*KeyEntry{"K1": {Look: sAt(1), Verdict: known(6, VerdictRetire)}, "K2": {Look: sAt(4), Verdict: known(6, VerdictAccept)}})})),
			vstate(one(vX2, &Contact{Keys: keys(map[string]*KeyEntry{"K1": found(5, 5)})})),
			contactMust(MustContact{Address: vX2, Name: ptrS("Xenia"), Current: cur("K2"), Keys: ks(map[string]string{"K1": StatusRetired})}.at(vX, vX2))),
		mergeCase("seen-after-the-owner-moved-away-from-the-key", "6.8", "The same at minute 7: the old key seen at a new address after the owner replaced it is not hers, and not trusted there.",
			vstate(one(vX, &Contact{Name: name(1, "Xenia"), Keys: keys(map[string]*KeyEntry{"K1": {Look: sAt(1), Verdict: known(6, VerdictRetire)}, "K2": {Look: sAt(4), Verdict: known(6, VerdictAccept)}})})),
			vstate(one(vX2, &Contact{Keys: keys(map[string]*KeyEntry{"K1": found(7, 7)})})),
			contactMust(MustContact{Address: vX, Name: ptrS("Xenia"), Current: cur("K2")}.at(vX), MustContact{Address: vX2, Name: ptrS(""), Current: cur(""), Keys: ks(map[string]string{"K1": StatusRetired})}.at(vX2))),
		mergeCase("a-key-second-at-an-address-joins-nothing", "6.8", "K1 is Xenia's. Another device saw F1 at her new address first: K1 waits there, and the two addresses stay apart, whichever key came to which device first.",
			vstate(one(vX, &Contact{Keys: keys(map[string]*KeyEntry{"K1": first(5)})}), one(vX2, &Contact{Keys: keys(map[string]*KeyEntry{"K1": found(6, 6)})})),
			vstate(one(vX2, &Contact{Keys: keys(map[string]*KeyEntry{"F1": first(1)})})),
			contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(false)}.at(vX), MustContact{Address: vX2, Current: cur("F1"), Warning: ptrB(true)}.at(vX2))),
		mergeCase("one-blocked-address-blocks-the-person", "6.2; 6.8", "Blocks are not joined across addresses: the block at the old address is in force, although the owner lifted a later one at the new address.",
			vstate(one(vX, &Contact{Blocked: sAt(3), Keys: keys(map[string]*KeyEntry{"K1": first(1)})})),
			vstate(one(vX2, &Contact{Blocked: sAt(5), Unblocked: sAt(5), Keys: keys(map[string]*KeyEntry{"K1": first(2)})})),
			contactMust(MustContact{Address: vX, Relation: RelationBlocked}.at(vX, vX2))),
		mergeCase("present-address-tie", "6.8", "Two checks with the same stamp, of a key first seen at both addresses at the same time: the address with the larger encoding. It is longer, so it is larger.",
			vstate(one(vX, &Contact{Keys: keys(map[string]*KeyEntry{"K1": found(2, 4)})})),
			vstate(one(vX2, &Contact{Keys: keys(map[string]*KeyEntry{"K1": found(2, 4)})})),
			contactMust(MustContact{Address: vX, Current: cur("K1")}.at(vX2, vX))),
		mergeCase("own-addresses", "6.9", "The owner's addresses: all are kept, the one taken last comes first.",
			vstate(own(vOwn, 7), own("owner@letters.example", 3)), vstate(own(vOwn, 0), own("owner@letters.example", 5)),
			&Must{OwnAddresses: []string{vOwn, "owner@letters.example"}}),
	}
}

func moveDecoding() []DecodeCase {
	t, u := uint64(at(2)), uint64(at(1))
	fp := VectorKey("K1")
	item := func(kind string, id, value any) HexBytes {
		return enc(map[string]any{"kind": kind, "id": id, "value": value})
	}
	entry := func(e map[string]any) HexBytes {
		return item(KindContact, vX, map[string]any{"keys": map[any]any{rawKey(fp[:]): e}})
	}
	return []DecodeCase{
		{Name: "found", What: "item", Data: entry(map[string]any{"look": u, "found": t}), Valid: true},
		{Name: "found-with-the-lookup", What: "item", Data: entry(map[string]any{"look": t, "found": t}), Valid: true},
		{Name: "found-before-the-first-lookup", What: "item", Data: entry(map[string]any{"look": t, "found": u}), Valid: false},
		{Name: "found-without-a-lookup", What: "item", Data: entry(map[string]any{"mail": []any{u, vhash("envelope", "L1")[:16]}, "found": t}), Valid: false},
		{Name: "own-address", What: "item", Data: item(KindAddress, vOwn, map[string]any{"taken": t}), Valid: true},
		{Name: "own-address-left", What: "item", Data: item(KindAddress, vOwn, map[string]any{}), Valid: true},
		{Name: "own-address-with-a-new-field", What: "item", Data: item(KindAddress, vOwn, map[string]any{"x_note": []any{t, "a"}}), Valid: true},
		{Name: "own-address-not-normalised", What: "item", Data: item(KindAddress, "Owner@mail.example", map[string]any{"taken": t}), Valid: false},
		{Name: "own-address-taken-at-0", What: "item", Data: item(KindAddress, vOwn, map[string]any{"taken": uint64(0)}), Valid: false},
	}
}
