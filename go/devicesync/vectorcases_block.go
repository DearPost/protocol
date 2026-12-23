package devicesync

// Blocking, unblocking and declining (SYNC.md 6.2, 6.6 and 7.3), doubtful
// and forged letters (SYNC.md 6.1 and 7.3), and invitation links with the
// QR mark (PROTOCOL.md 7.5).

const vOld = "friend@mail.test" // an old email address

func (b *sb) openLink(dev int, addr, key string, qr bool) {
	b.step(Step{Op: "open_invitation", Device: dev, Address: addr, Key: keyp(key), Token: vhash("answer", addr)[:16], QR: qr})
}

func blockScenarios() []ScenarioCase {
	var out []ScenarioCase
	add := func(name, covers, notes string, devices int, run func(b *sb)) {
		b := scenario(name, covers, notes, devices)
		run(b)
		b.c.Converge = true
		out = append(out, b.c)
	}
	letter := func(id, section string) MustLetter { return MustLetter{ID: vEnv(id), Section: section} }
	gone := func(id string) MustLetter { return MustLetter{ID: vEnv(id), Absent: true} }

	add("a-block-keeps-what-came-before-it", "6.6; 7.3",
		"Xenia is a contact; her letter L1 is in the Mailbox, and L2, signed by a key the owner does not trust, waits in Requests. Old email O1 and a request R1 from Bob came too. On the other device the owner blocks Xenia, Bob and the old email address. Each block leaves what came before it where it was, in the Mailbox and in Old Email, and deletes the person's letters in Requests, on every device. What they send later does not show.", 2, func(b *sb) {
			b.receive(0, "L1", vX, "K1", false)
			b.rel(0, vX, RelationContact)
			b.receive(0, "L2", vX, "K2", false)
			b.receiveType(0, "O1", TypeOldEmail, vOld)
			b.receive(0, "R1", vB, "K3", false)
			b.syncAll()
			b.rel(1, vX, RelationBlocked)
			b.rel(1, vB, RelationBlocked)
			b.rel(1, vOld, RelationBlocked)
			b.syncAll()
			b.expectAll(&Must{
				Contacts: []MustContact{{Address: vX, Relation: RelationBlocked}, {Address: vB, Relation: RelationBlocked}, {Address: vOld, Relation: RelationBlocked}},
				Letters:  []MustLetter{{ID: vEnv("L1"), Section: SectionMailbox, Photos: ptrB(true)}, letter("O1", SectionOldEmail), gone("L2"), gone("R1")},
			})
			b.receive(0, "L3", vX, "K1", false)
			b.receiveType(0, "O2", TypeOldEmail, vOld)
			b.receive(0, "R2", vB, "K3", false)
			b.syncAll()
			b.expectAll(&Must{Letters: []MustLetter{letter("L1", SectionMailbox), letter("O1", SectionOldEmail), letter("L3", SectionHidden), letter("O2", SectionHidden), letter("R2", SectionHidden)}})
		})

	add("block-and-delete", "6.6; 7.3",
		"The owner blocks Xenia and deletes her letters: those in the Mailbox and in Requests, her old email, and a letter the device still holds for its delivery hour. Carol's request stays.", 2, func(b *sb) {
			b.receive(0, "L1", vX, "K1", false)
			b.rel(0, vX, RelationContact)
			b.receive(0, "L2", vX, "K2", false)
			b.receiveType(0, "O1", TypeOldEmail, vX)
			b.receive(0, "C1", vC, "K3", false)
			b.syncAll()
			b.receive(0, "L4", vX, "K1", true)
			b.syncHeld(0, 1)
			b.blockAndDelete(1, vX)
			b.expect(1, &Must{Contacts: []MustContact{{Address: vX, Relation: RelationBlocked}}, Letters: []MustLetter{gone("L1"), gone("L2"), gone("O1"), gone("L4"), letter("C1", SectionRequests)}})
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Relation: RelationBlocked}}, Letters: []MustLetter{gone("L1"), gone("L2"), gone("O1"), gone("L4"), letter("C1", SectionRequests)}})
		})

	add("unblock-keeps-a-contact-a-contact", "6.2; 6.6",
		"Unblocking lifts the block and nothing else. Xenia is a contact again, and L2, which came while she was blocked, shows in the Mailbox. Bob, whom the owner declined before blocking him, is declined again, and his next letter comes to Requests.", 2, func(b *sb) {
			b.receive(0, "L1", vX, "K1", false)
			b.rel(0, vX, RelationContact)
			b.rel(0, vX, RelationBlocked)
			b.receive(0, "B1", vB, "K2", false)
			b.rel(0, vB, RelationDeclined)
			b.rel(0, vB, RelationBlocked)
			b.syncAll()
			b.receive(1, "L2", vX, "K1", false)
			b.expect(1, &Must{Letters: []MustLetter{letter("L1", SectionMailbox), letter("L2", SectionHidden)}})
			b.unblock(1, vX)
			b.unblock(1, vB)
			b.receive(1, "B2", vB, "K2", false)
			b.syncAll()
			b.expectAll(&Must{
				Contacts: []MustContact{{Address: vX, Relation: RelationContact}, {Address: vB, Relation: RelationDeclined}},
				Letters:  []MustLetter{letter("L1", SectionMailbox), letter("L2", SectionMailbox), gone("B1"), letter("B2", SectionRequests)},
			})
		})

	add("decline-deletes-the-requests", "6.6",
		"Declining Bob deletes every letter of his in Requests on every device, also R2, which the device holds for its delivery hour; R3, which comes later, is in Requests again. Declining never lifts a block: blocked and then declined, Bob stays blocked until the owner accepts him, and then R4, which came during the block, is in the Mailbox.", 2, func(b *sb) {
			b.receive(0, "R1", vB, "K2", false)
			b.receive(0, "R2", vB, "K2", true)
			b.rel(0, vB, RelationDeclined)
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vB, Relation: RelationDeclined}}, Letters: []MustLetter{gone("R1"), gone("R2")}})
			b.receive(1, "R3", vB, "K2", false)
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vB, Relation: RelationDeclined}}, Letters: []MustLetter{letter("R3", SectionRequests)}})
			b.rel(1, vB, RelationBlocked)
			b.rel(1, vB, RelationDeclined)
			b.receive(0, "R4", vB, "K2", false)
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vB, Relation: RelationBlocked}}, Letters: []MustLetter{gone("R3"), letter("R4", SectionHidden)}})
			b.rel(0, vB, RelationContact)
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vB, Relation: RelationContact}}, Letters: []MustLetter{letter("R4", SectionMailbox)}})
		})

	add("a-doubtful-letter-of-a-contact-is-deleted-alone", "7.3",
		"Xenia is a contact. L2, signed by a key the owner does not trust, and L3, from a device she revoked, wait in Requests with a warning. The owner deletes them, one by one: Xenia stays a contact, L1 stays in the Mailbox, and the key K2 still waits for the owner's decision until the owner keeps her key.", 2, func(b *sb) {
			b.receive(0, "L1", vX, "K1", false)
			b.rel(0, vX, RelationContact)
			b.receive(0, "L2", vX, "K2", false)
			b.receive(0, "L3", vX, "K1", false)
			b.step(Step{Op: "revoked_device", Device: 0, ID: envp("L3")})
			b.syncAll()
			b.expectAll(&Must{Letters: []MustLetter{{ID: vEnv("L2"), Section: SectionRequests, Warning: ptrB(true)}, {ID: vEnv("L3"), Section: SectionRequests, Warning: ptrB(true)}}})
			b.step(Step{Op: "delete_letter", Device: 1, ID: envp("L2")})
			b.step(Step{Op: "delete_letter", Device: 1, ID: envp("L3")})
			b.syncAll()
			b.expectAll(&Must{
				Contacts: []MustContact{{Address: vX, Relation: RelationContact, Current: cur("K1"), Warning: ptrB(true), Keys: ks(map[string]string{"K2": StatusPending})}},
				Letters:  []MustLetter{letter("L1", SectionMailbox), gone("L2"), gone("L3")},
			})
			b.step(Step{Op: "keep", Device: 0, Address: vX})
			b.syncAll()
			b.expectAll(contactMust(MustContact{Address: vX, Relation: RelationContact, Current: cur("K1"), Warning: ptrB(false), Keys: ks(map[string]string{"K2": StatusRefused})}))
		})

	add("a-forged-letter-vouches-for-nobody", "6.1; 6.6; 7.3",
		"The device that opened F and G found them forged, so their heads name no sender. F comes from Xenia's address and carries the token of the owner's invitation, G from Bob's. Neither shows a key, answers the invitation or touches a contact: both are in Requests, forged, with a warning and without photos, on every device. Deleting F leaves Xenia as she was.", 2, func(b *sb) {
			b.receive(0, "L1", vX, "K1", false)
			b.rel(0, vX, RelationContact)
			b.step(Step{Op: "create_invitation", Device: 0, Token: tokb("I1")})
			b.receiveTok(0, "F", vX, "", "I1", false)
			b.receive(0, "G", vB, "", false)
			b.syncAll()
			b.expectAll(&Must{
				Contacts: []MustContact{{Address: vX, Relation: RelationContact, Current: cur("K1"), Warning: ptrB(false), InvitationMatched: ptrB(false)}, {Address: vB, Absent: true}},
				Letters: []MustLetter{
					{ID: vEnv("F"), Section: SectionRequests, Forged: ptrB(true), Warning: ptrB(true), Photos: ptrB(false)},
					{ID: vEnv("G"), Section: SectionRequests, Forged: ptrB(true), Warning: ptrB(true), Photos: ptrB(false)},
					{ID: vEnv("L1"), Section: SectionMailbox, Forged: ptrB(false)}},
			})
			b.step(Step{Op: "delete_letter", Device: 1, ID: envp("F")})
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact, Current: cur("K1"), Warning: ptrB(false)}}, Letters: []MustLetter{gone("F"), letter("L1", SectionMailbox)}})
		})

	add("a-qr-link-compares-the-key", "6.6; PROTOCOL.md 7.5",
		"A link with the QR mark compares the key by the code, however the app got it; a link without it only invites. Xenia's link with the mark makes K1 current and verified. Bob's link without it makes K2 current, vouched for by an invitation, not verified. A refused key comes back by the code, as with the safety code (rule S), and never by a link without the mark: Carol's K3 is current again, Bob's refused K4 stays refused.", 2, func(b *sb) {
			b.keyOp("lookup", 0, vX, "K1")
			b.openLink(0, vX, "K1", true)
			b.rel(0, vX, RelationContact)
			b.keyOp("lookup", 1, vB, "K2")
			b.openLink(1, vB, "K2", false)
			b.rel(1, vB, RelationContact)
			b.receive(1, "LB", vB, "K4", false)
			b.keyOp("refuse", 1, vB, "K4")
			b.keyOp("lookup", 1, vB, "K4")
			b.openLink(1, vB, "K4", false)
			b.receive(0, "LC", vC, "K3", false)
			b.keyOp("refuse", 0, vC, "K3")
			b.keyOp("lookup", 0, vC, "K3")
			b.openLink(0, vC, "K3", true)
			b.syncAll()
			b.expectAll(contactMust(
				MustContact{Address: vX, Relation: RelationContact, Current: cur("K1"), Verified: ptrB(true), InvitationMatched: ptrB(false), Awaiting: ptrB(false)},
				MustContact{Address: vB, Relation: RelationContact, Current: cur("K2"), Verified: ptrB(false), InvitationMatched: ptrB(true), Keys: ks(map[string]string{"K4": StatusRefused})},
				MustContact{Address: vC, Current: cur("K3"), Verified: ptrB(true), Warning: ptrB(false)},
			))
		})
	return out
}

func blockMerges() []MergeCase {
	first := func(n int) *KeyEntry { return &KeyEntry{Look: sAt(n), Verdict: known(n, VerdictAccept)} }
	at := func(id, from string, n int) func(*State) {
		return withLetter(id, &Letter{Head: parsedHead(vHead(TypeLetter, from, "K1", "", id)), Received: sAt(n)})
	}
	return []MergeCase{
		mergeCase("the-earliest-block-of-the-person-counts", "6.2; 6.8; 7.3", "Xenia is one contact at two addresses, K1 trusted at both. One device blocked her old address at minute 3, another her new one at minute 5. A block holds for the person, so the earlier one counts at both: L0, received at minute 2, stays in the Mailbox; L4, received at minute 4 from the new address, does not show.",
			vstate(withContact(vX, &Contact{Relation: known(1, RelationContact), Blocked: sAt(3), Keys: keys(map[string]*KeyEntry{"K1": first(1)})}), at("L0", vX2, 2),
				withContact(vX2, &Contact{Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(2, "L0")}})})),
			vstate(withContact(vX2, &Contact{Blocked: sAt(5), Keys: keys(map[string]*KeyEntry{"K1": {Mail: mail(2, "L0")}})}), at("L4", vX2, 4)),
			&Must{Contacts: []MustContact{MustContact{Address: vX, Relation: RelationBlocked}.at(vX, vX2)}, Letters: []MustLetter{{ID: vEnv("L0"), Section: SectionMailbox}, {ID: vEnv("L4"), Section: SectionHidden}}}),
	}
}
