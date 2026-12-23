package devicesync

// A code or a link that names another key for an address than the lookup
// of the address returns (SYNC.md 6.6): the key the lookup returned is
// doubted until the owner decides about it (SYNC.md 7.2).

// linkLookedUp is the owner opening an invitation link that names named
// for addr, with the QR mark if qr; the lookup it starts returns looked.
func (b *sb) linkLookedUp(dev int, addr, named, looked string, qr bool) {
	b.step(Step{Op: "open_invitation", Device: dev, Address: addr, Key: keyp(named), Lookup: keyp(looked), Token: vhash("answer", addr)[:16], QR: qr})
}

// codeLookedUp is the owner comparing the safety code, which names named
// for addr; the lookup it starts returns looked.
func (b *sb) codeLookedUp(dev int, addr, named, looked string) {
	b.step(Step{Op: "scan", Device: dev, Address: addr, Key: keyp(named), Lookup: keyp(looked)})
}

func doubtScenarios() []ScenarioCase {
	var out []ScenarioCase
	add := func(name, covers, notes string, devices int, run func(b *sb)) {
		b := scenario(name, covers, notes, devices)
		run(b)
		b.c.Converge = true
		out = append(out, b.c)
	}
	// The contact awaits the owner's decision: no current key, K1 waits.
	awaiting := func(relation string) MustContact {
		return MustContact{Address: vX, Relation: relation, Current: cur(""), Awaiting: ptrB(false), Verified: ptrB(false), InvitationMatched: ptrB(false),
			Warning: ptrB(true), Keys: ks(map[string]string{"K1": StatusPending, "F1": ""})}
	}
	doubtful := func(id string) MustLetter {
		return MustLetter{ID: vEnv(id), Section: SectionRequests, Warning: ptrB(true), Photos: ptrB(false)}
	}
	// The phone opens a link naming F1, the lookup returns K1; Xenia's
	// letter L1, signed by K1, comes to the Mac, and the owner accepts her.
	doubtedContact := func(b *sb) {
		b.linkLookedUp(0, vX, "F1", "K1", false)
		b.sync(0, 1)
		b.receive(1, "L1", vX, "K1", false)
		b.rel(1, vX, RelationContact)
		b.syncAll()
		b.expectAll(&Must{Contacts: []MustContact{awaiting(RelationContact)}, Letters: []MustLetter{doubtful("L1")}})
	}

	add("doubt-a-link-that-names-another-key", "6.6 a code or a link; 7.2 doubted",
		"The owner opens Xenia's invitation link, without the QR mark, on the phone. It names F1, but the lookup of her address returns K1. The phone writes the lookup and contradicted on K1, and nothing of the link: no F1, no answer token, no contact. On both devices the contact has no current key and K1 waits with the warning: the contact awaits the owner's decision, and no letter is sealed for K1 until then.", 2, func(b *sb) {
			b.linkLookedUp(0, vX, "F1", "K1", false)
			b.expect(0, contactMust(awaiting(RelationNone)))
			b.sync(0, 1)
			b.expect(1, contactMust(awaiting(RelationNone)))
		})

	add("doubt-a-link-kept-offline", "6.6 a code or a link; 7.2 doubted",
		"The owner added Xenia on the phone: the lookup returned K1, trusted on first use, and her letter L1 reached the Mac, in Requests without a warning. Later the phone, offline, opens an invitation link that names F1 and keeps it; nothing is written yet. Once it can look the address up, the lookup still returns K1, and only then the phone writes contradicted on K1, with the stamp of that time: the open_invitation step is the lookup. It writes nothing of the link: no answer token, and Xenia does not become a contact. From then on K1 is doubted on both devices, and the contact awaits the owner's decision. L1 came before the doubt, signed by K1, the current key apart from doubts, so it stays where it was: in Requests without a warning.", 2, func(b *sb) {
			b.lookup(0, vX, "K1")
			b.sync(0, 1)
			b.receive(1, "L1", vX, "K1", false)
			b.sync(1, 0)
			b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Current: cur("K1"), Warning: ptrB(false)}},
				Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionRequests, Warning: ptrB(false)}}})
			b.linkLookedUp(0, vX, "F1", "K1", false)
			kept := MustLetter{ID: vEnv("L1"), Section: SectionRequests, Warning: ptrB(false)}
			b.expect(0, &Must{Contacts: []MustContact{awaiting(RelationNone)}, Letters: []MustLetter{kept}})
			b.sync(0, 1)
			b.expect(1, &Must{Contacts: []MustContact{awaiting(RelationNone)}, Letters: []MustLetter{kept}})
		})

	add("doubt-a-forged-link-makes-no-contact", "6.6 a code or a link; 7.2 doubted",
		"Bob wrote the owner a request, signed by his key K3, and the owner declined him. Then Bob sends a link he made: it names his own address with Xenia's key F1. The owner opens it on the phone, and the lookup of Bob's address returns K3. The phone writes the lookup and contradicted on K3, and nothing of the link: no answer token, and Bob stays declined, on both devices. K3 waits with the warning, and Bob's next letter waits in Requests with it. When the owner trusts K3, the warning goes, and Bob is still declined: his letter stays in Requests, without a warning.", 2, func(b *sb) {
			b.receive(0, "R1", vB, "K3", false)
			b.rel(0, vB, RelationDeclined)
			b.sync(0, 1)
			b.linkLookedUp(0, vB, "F1", "K3", false)
			b.receive(1, "R2", vB, "K3", false)
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vB, Relation: RelationDeclined, Current: cur(""), Warning: ptrB(true), Keys: ks(map[string]string{"K3": StatusPending, "F1": ""})}},
				Letters: []MustLetter{{ID: vEnv("R1"), Absent: true}, doubtful("R2")}})
			b.keyOp("trust", 1, vB, "K3")
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vB, Relation: RelationDeclined, Current: cur("K3"), Warning: ptrB(false), Keys: ks(map[string]string{"K3": StatusCurrent, "F1": ""})}},
				Letters: []MustLetter{{ID: vEnv("R2"), Section: SectionRequests, Warning: ptrB(false), Photos: ptrB(false)}}})
		})

	add("doubt-a-letter-of-the-doubted-key-stays-in-requests", "7.3 trusted; 7.2 doubted",
		"After the mismatch on the phone, Xenia's letter L1, signed by K1, comes to the Mac. It shows in Requests with the warning and without photos on both devices, and it stays there after the owner accepts Xenia: a letter signed by a doubted key is not trusted, also from a contact.", 2, func(b *sb) {
			b.linkLookedUp(0, vX, "F1", "K1", false)
			b.sync(0, 1)
			b.receive(1, "L1", vX, "K1", false)
			b.expect(1, &Must{Contacts: []MustContact{awaiting(RelationNone)}, Letters: []MustLetter{doubtful("L1")}})
			b.sync(1, 0)
			b.expect(0, &Must{Contacts: []MustContact{awaiting(RelationNone)}, Letters: []MustLetter{doubtful("L1")}})
			b.rel(1, vX, RelationContact)
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{awaiting(RelationContact)}, Letters: []MustLetter{doubtful("L1")}})
		})

	add("doubt-trusting-the-key-clears-it", "6.6 trust; 7.2 doubted",
		"As in doubt-a-letter-of-the-doubted-key-stays-in-requests. Then the owner trusts K1 on the Mac: its accept is later than contradicted, so K1 is current again on both devices, nothing waits, and L1 moves to the Mailbox with photos.", 2, func(b *sb) {
			doubtedContact(b)
			b.keyOp("trust", 1, vX, "K1")
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact, Current: cur("K1"), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusCurrent, "F1": ""})}},
				Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionMailbox, Warning: ptrB(false), Photos: ptrB(true)}}})
		})

	add("doubt-comparing-the-key-clears-it", "6.6 compare by the code; 7.2 doubted",
		"The safety code the owner compares on the phone names F1, but the lookup returns K1: K1 is doubted, and Xenia's letter L1, signed by K1, waits in Requests with the warning. Later Xenia shows the QR code of her app, which the Mac opens: it names K1, and the lookup returns K1, so the Mac writes the lookup and then the comparison, and makes Xenia a contact. The comparison is later than contradicted: K1 is current and verified on both devices, nothing waits, and L1 is in the Mailbox.", 2, func(b *sb) {
			b.codeLookedUp(0, vX, "F1", "K1")
			b.sync(0, 1)
			b.receive(1, "L1", vX, "K1", false)
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{awaiting(RelationNone)}, Letters: []MustLetter{doubtful("L1")}})
			b.linkLookedUp(1, vX, "K1", "K1", true)
			b.rel(1, vX, RelationContact)
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact, Current: cur("K1"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusCurrent, "F1": ""})}},
				Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionMailbox, Photos: ptrB(true)}}})
		})

	add("doubt-refusing-the-key", "6.6 refuse; 7.2 doubted",
		"As in doubt-a-letter-of-the-doubted-key-stays-in-requests. Then the owner refuses K1 on the Mac. K1 is refused on both devices and the warning goes: the contact has no current key and no key that waits. L1, signed by K1, stays in Requests with the warning.", 2, func(b *sb) {
			doubtedContact(b)
			b.keyOp("refuse", 1, vX, "K1")
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact, Current: cur(""), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRefused, "F1": ""})}},
				Letters: []MustLetter{doubtful("L1")}})
		})

	add("doubt-a-later-comparison-of-another-key-settles-it", "7.2 rule S; 7.2 doubted",
		"The phone casts doubt on K1: a link names F1, and the lookup returns K1. The Mac, before it synchronises, compares Xenia's key R by the code, and the lookup it starts returns R. Merged, K1 was seen before the comparison, and contradicted is not activity, so rule S settles K1: it is refused, and R is current and verified with nothing waiting, on both devices.", 2, func(b *sb) {
			b.linkLookedUp(0, vX, "F1", "K1", false)
			b.expect(0, contactMust(awaiting(RelationNone)))
			b.codeLookedUp(1, vX, "R", "R")
			b.syncAll()
			b.expectAll(contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRefused, "R": StatusCurrent, "F1": ""})}))
		})

	add("doubt-a-key-the-owner-trusted-before", "7.2 doubted; 7.3 trusted",
		"Xenia is a contact and the owner trusted her key K1; her letter L1 is in the Mailbox. On the Mac the owner opens a link with the QR mark that names F1, and the lookup returns K1. Contradicted is later than the owner's trust, so K1 is doubted: on both devices the contact has no current key and K1 waits with the warning. L1 came before the doubt, signed by K1, the current key apart from doubts, so it stays in the Mailbox with photos: a link cannot pull earlier letters out of the Mailbox. Xenia's next letter L2, signed by K1, comes to the phone after the doubt and is in Requests with the warning. The owner trusts K1 on the phone, and both letters are in the Mailbox.", 2, func(b *sb) {
			inMailbox := func(id string) MustLetter {
				return MustLetter{ID: vEnv(id), Section: SectionMailbox, Warning: ptrB(false), Photos: ptrB(true)}
			}
			b.receive(0, "L1", vX, "K1", false)
			b.rel(0, vX, RelationContact)
			b.keyOp("trust", 0, vX, "K1")
			b.sync(0, 1)
			b.expect(1, &Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact, Current: cur("K1"), Warning: ptrB(false)}},
				Letters: []MustLetter{inMailbox("L1")}})
			b.linkLookedUp(1, vX, "F1", "K1", true)
			b.expect(1, &Must{Contacts: []MustContact{awaiting(RelationContact)}, Letters: []MustLetter{inMailbox("L1")}})
			b.sync(1, 0)
			b.receive(0, "L2", vX, "K1", false)
			b.expect(0, &Must{Contacts: []MustContact{awaiting(RelationContact)}, Letters: []MustLetter{inMailbox("L1"), doubtful("L2")}})
			b.sync(0, 1)
			b.expect(1, &Must{Contacts: []MustContact{awaiting(RelationContact)}, Letters: []MustLetter{inMailbox("L1"), doubtful("L2")}})
			b.keyOp("trust", 0, vX, "K1")
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact, Current: cur("K1"), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusCurrent, "F1": ""})}},
				Letters: []MustLetter{inMailbox("L1"), inMailbox("L2")}})
		})

	add("doubt-a-forged-link-keeps-earlier-letters", "7.2 current key apart from doubts; 7.3 trusted",
		"Xenia is a contact, and her key K1 is trusted only on first use; her letter L1 is in the Mailbox. Someone sends the owner a link that names Xenia's address with another key F1, and the owner opens it on the Mac; the lookup returns K1. K1 is doubted: on both devices the contact has no current key and K1 waits with the warning. L1 came before the doubt, signed by K1, the current key apart from doubts, so it stays in the Mailbox with photos. Xenia's next letter L2, signed by K1, comes to the phone after the doubt and is in Requests with the warning until the owner decides about K1.", 2, func(b *sb) {
			inMailbox := MustLetter{ID: vEnv("L1"), Section: SectionMailbox, Warning: ptrB(false), Photos: ptrB(true)}
			b.receive(0, "L1", vX, "K1", false)
			b.rel(0, vX, RelationContact)
			b.sync(0, 1)
			b.expect(1, &Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact, Current: cur("K1"), Warning: ptrB(false)}},
				Letters: []MustLetter{inMailbox}})
			b.linkLookedUp(1, vX, "F1", "K1", false)
			b.expect(1, &Must{Contacts: []MustContact{awaiting(RelationContact)}, Letters: []MustLetter{inMailbox}})
			b.sync(1, 0)
			b.receive(0, "L2", vX, "K1", false)
			b.expect(0, &Must{Contacts: []MustContact{awaiting(RelationContact)}, Letters: []MustLetter{inMailbox, doubtful("L2")}})
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{awaiting(RelationContact)}, Letters: []MustLetter{inMailbox, doubtful("L2")}})
		})

	add("doubt-a-waiting-key-leaves-the-current-one", "7.2 current key; 7.2 doubted",
		"Xenia is a contact, her key K1 is current on first use, and her letter L1 is in the Mailbox. A letter L2 signed by another key K2 comes later: K2 waits with the warning, and L2 is in Requests with it. On the Mac the owner opens a link that names F1, and the lookup of her address returns K2, so K2 is doubted. K1 is still the current key apart from doubts and is not doubted, so it stays current: on both devices K1 is current, K2 waits with the warning, L1 stays in the Mailbox with photos, and L2 stays in Requests with the warning.", 2, func(b *sb) {
			b.receive(0, "L1", vX, "K1", false)
			b.rel(0, vX, RelationContact)
			b.receive(0, "L2", vX, "K2", false)
			b.sync(0, 1)
			b.linkLookedUp(1, vX, "F1", "K2", false)
			b.syncAll()
			b.expectAll(&Must{Contacts: []MustContact{{Address: vX, Relation: RelationContact, Current: cur("K1"), Warning: ptrB(true), Keys: ks(map[string]string{"K1": StatusCurrent, "K2": StatusPending, "F1": ""})}},
				Letters: []MustLetter{{ID: vEnv("L1"), Section: SectionMailbox, Warning: ptrB(false), Photos: ptrB(true)}, doubtful("L2")}})
		})

	add("doubt-a-fresh-key-is-not-trusted-on-first-use", "7.2 current key; 7.2 doubted",
		"The phone casts doubt on K1: a link names F1, and the lookup of Xenia's address returns K1. Then a letter L2 from her address, signed by another key K2, comes to the Mac, and the owner accepts Xenia there. K1, seen first, is the current key apart from doubts and is doubted, so K2, seen after it, is not trusted on first use: on both devices the contact has no current key, K1 and K2 wait with the warning, and L2 is in Requests with the warning. A post office that substitutes the key gains nothing by signing with a fresh one.", 2, func(b *sb) {
			both := MustContact{Address: vX, Current: cur(""), Verified: ptrB(false), Warning: ptrB(true), Keys: ks(map[string]string{"K1": StatusPending, "K2": StatusPending, "F1": ""})}
			b.linkLookedUp(0, vX, "F1", "K1", false)
			b.sync(0, 1)
			b.receive(1, "L2", vX, "K2", false)
			b.expect(1, &Must{Contacts: []MustContact{both}, Letters: []MustLetter{doubtful("L2")}})
			b.rel(1, vX, RelationContact)
			b.syncAll()
			both.Relation = RelationContact
			b.expectAll(&Must{Contacts: []MustContact{both}, Letters: []MustLetter{doubtful("L2")}})
		})
	return out
}

func doubtMerges() []MergeCase {
	var out []MergeCase
	add := func(c MergeCase) { out = append(out, c) }
	contact := func(m map[string]*KeyEntry) *State { return vstate(withContact(vX, &Contact{Keys: keys(m)})) }
	doubted := MustContact{Address: vX, Current: cur(""), Verified: ptrB(false), Warning: ptrB(true), Keys: ks(map[string]string{"K1": StatusPending})}

	add(mergeCase("contradicted-latest-wins", "5.4; 7.2 doubted",
		"contradicted, a register [stamp, true], joins by the later stamp. One side trusted K1 at minute 3 after a contradiction at minute 2; the other holds a contradiction at minute 4, which that trust did not see. Merged, contradicted is 4, later than the trust: K1 is doubted, the contact has no current key and K1 waits with the warning.",
		contact(map[string]*KeyEntry{"K1": {Look: sAt(1), Contradicted: sAt(2), Verdict: known(3, VerdictAccept)}}),
		contact(map[string]*KeyEntry{"K1": {Look: sAt(1), Contradicted: sAt(4)}}),
		contactMust(doubted)))
	add(mergeCase("a-decision-after-the-contradiction-clears-it", "7.2 doubted",
		"K1 was contradicted at minute 2 and trusted at minute 3: the decision is later, so K1 is not doubted and is current, without a warning.",
		contact(map[string]*KeyEntry{"K1": {Look: sAt(1), Contradicted: sAt(2)}}),
		contact(map[string]*KeyEntry{"K1": {Look: sAt(1), Verdict: known(3, VerdictAccept)}}),
		contactMust(MustContact{Address: vX, Current: cur("K1"), Warning: ptrB(false)})))
	add(mergeCase("a-comparison-after-the-contradiction-clears-it", "7.2 doubted",
		"K1 was contradicted at minute 2 and compared by the code at minute 3: K1 is current and verified, without a warning.",
		contact(map[string]*KeyEntry{"K1": {Look: sAt(1), Contradicted: sAt(2)}}),
		contact(map[string]*KeyEntry{"K1": {Person: sAt(3), Verdict: known(3, VerdictAccept)}}),
		contactMust(MustContact{Address: vX, Current: cur("K1"), Verified: ptrB(true), Warning: ptrB(false)})))
	add(mergeCase("a-contradiction-after-the-comparison", "7.2 doubted",
		"K1 was compared by the code at minute 3, and a code or a link that named another key contradicted it at minute 4: K1 is doubted, so it is not current and not verified, and it waits with the warning.",
		contact(map[string]*KeyEntry{"K1": {Look: sAt(1), Person: sAt(3), Verdict: known(3, VerdictAccept)}}),
		contact(map[string]*KeyEntry{"K1": {Look: sAt(1), Contradicted: sAt(4)}}),
		contactMust(doubted)))
	add(mergeCase("a-refused-key-stays-refused", "7.2 doubted",
		"A contradiction never brings back a key the owner refused: K1, refused at minute 2 and contradicted at minute 3, stays refused, and nothing waits.",
		contact(map[string]*KeyEntry{"K1": {Look: sAt(1), Verdict: known(2, VerdictRefuse)}}),
		contact(map[string]*KeyEntry{"K1": {Look: sAt(1), Contradicted: sAt(3)}}),
		contactMust(MustContact{Address: vX, Current: cur(""), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRefused})})))
	add(mergeCase("a-doubted-key-is-not-a-candidate", "7.2 current key",
		"K1 was seen first, then contradicted; K2 came later in a letter. A doubted key is no candidate for the current key, and K1, seen first, is the current key apart from doubts, so K2 is not trusted on first use either: the contact has no current key, and K1 and K2 wait with the warning.",
		contact(map[string]*KeyEntry{"K1": {Look: sAt(1), Contradicted: sAt(2)}}),
		contact(map[string]*KeyEntry{"K2": {Mail: mail(3, "L3")}}),
		contactMust(MustContact{Address: vX, Current: cur(""), Warning: ptrB(true), Keys: ks(map[string]string{"K1": StatusPending, "K2": StatusPending})})))
	add(mergeCase("a-trusted-key-beside-a-doubted-one", "7.2 current key",
		"K1 was seen first, then contradicted; the owner trusted K2, seen later. A positive key is current beside a doubted one: K2 is current, and K1 waits with the warning.",
		contact(map[string]*KeyEntry{"K1": {Look: sAt(1), Contradicted: sAt(2)}}),
		contact(map[string]*KeyEntry{"K2": {Look: sAt(3), Verdict: known(3, VerdictAccept)}}),
		contactMust(MustContact{Address: vX, Current: cur("K2"), Warning: ptrB(true), Keys: ks(map[string]string{"K1": StatusPending, "K2": StatusCurrent})})))
	add(mergeCase("a-contradiction-is-not-activity", "7.2 rule S",
		"K1 was seen at minute 1, R was compared by the code at minute 4, and a device that had not seen the comparison contradicted K1 at minute 5. contradicted is not activity: K1's activity is minute 1, before the comparison, so rule S refuses it, and R is current and verified with nothing waiting.",
		contact(map[string]*KeyEntry{"K1": {Look: sAt(1), Contradicted: sAt(5)}}),
		contact(map[string]*KeyEntry{"R": {Look: sAt(3), Person: sAt(4), Verdict: known(4, VerdictAccept)}}),
		contactMust(MustContact{Address: vX, Current: cur("R"), Verified: ptrB(true), Warning: ptrB(false), Keys: ks(map[string]string{"K1": StatusRefused})})))
	return out
}

func doubtDecoding() []DecodeCase {
	fp := VectorKey("K1")
	env := vEnv("L1")
	t := uint64(at(1))
	entry := func(e map[string]any) []byte {
		return enc(map[string]any{"kind": KindContact, "id": vX, "value": map[string]any{"keys": map[any]any{rawKey(fp[:]): e}}})
	}
	mark := func(t uint64) []any { return []any{t, true} }
	return []DecodeCase{
		{Name: "key-contradicted", What: "item", Data: entry(map[string]any{"look": t, "contradicted": mark(t + 1)}), Valid: true},
		{Name: "key-contradicted-at-the-lookup", What: "item", Data: entry(map[string]any{"look": t, "contradicted": mark(t)}), Valid: true},
		{Name: "key-contradicted-without-look", What: "item", Data: entry(map[string]any{"mail": []any{t, env[:]}, "contradicted": mark(t)}), Valid: false},
		{Name: "key-contradicted-before-look", What: "item", Data: entry(map[string]any{"look": t + 1, "contradicted": mark(t)}), Valid: false},
		{Name: "key-contradicted-as-a-bare-stamp", What: "item", Data: entry(map[string]any{"look": t, "contradicted": t}), Valid: false},
		{Name: "key-contradicted-false", What: "item", Data: entry(map[string]any{"look": t, "contradicted": []any{t, false}}), Valid: false},
		{Name: "key-contradicted-stamp-0", What: "item", Data: entry(map[string]any{"look": t, "contradicted": mark(0)}), Valid: false},
	}
}
