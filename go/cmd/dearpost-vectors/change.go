package main

import (
	"encoding/json"
	"os"
	"slices"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Vectors of changing and deleting an address (testvectors/change-v0.1.json,
// PROTOCOL.md, sections 6.8 and 6.9): Bob takes another address and later
// the first one back, moves to another post office and asks for a deletion;
// Alice moves and tells Bob.

func genChange() {
	bob := makeParty(recipient, "bob")
	alice := makeParty(sender, "alice")
	const (
		now      = created + 30*86400
		bobNew   = "robert@b.test"
		bobAway  = "bob@c.test"
		aliceNew = "alice.new@a.test"
	)
	at := time.Unix(now, 0)
	hex := func(v any) string { return hx(dearpost.MustMarshal(v)) }

	// Bob's record before the change: the phone of v0.1.json, a laptop that
	// is not active yet, and a tablet he revoked.
	device := func(label string, activeFrom uint64) (*dearpost.SigningKey, dearpost.DeviceCertificate) {
		key, err := dearpost.SigningKeyFromSeed(seed("bob "+label, 64))
		must(err)
		c := dearpost.DeviceCertificate{V: dearpost.Version, Address: recipient, DeviceID: seed("bob "+label+" id", 16), DeviceKey: key.Public(), Created: created + 86400, ActiveFrom: activeFrom}
		must(c.Sign(bob.identity))
		return key, c
	}
	_, laptop := device("laptop", now+3600)
	_, tablet := device("tablet", created+86400)
	current, err := dearpost.NewRecord(bob.identity, recipient, 3, []dearpost.DeviceCertificate{bob.cert, tablet, laptop}, [][]byte{tablet.DeviceID})
	must(err)

	pointer := func(identity *dearpost.SigningKey, from, to string) dearpost.MovePointer {
		m, err := dearpost.NewMovePointer(identity, from, to, at)
		must(err)
		return m
	}
	record := func(cur dearpost.AddressRecord, to string, version uint64) *dearpost.AddressRecord {
		r, err := dearpost.ChangeRecord(bob.identity, cur, to, version)
		must(err)
		return &r
	}
	settings := func(address string, version uint64, deviceID []byte, key *dearpost.SigningKey) *dearpost.AddressSettings {
		s := dearpost.AddressSettings{Address: address, Version: version, OldEmail: false, Language: "sk"}
		must(s.Sign(deviceID, key))
		return &s
	}
	change := dearpost.AddressChange{Move: pointer(bob.identity, recipient, bobNew), Show: true, Record: record(current, bobNew, 1), Settings: settings(bobNew, 1, bob.deviceID, bob.device)}
	must(change.Check(current, bob.deviceID, 1))
	away := dearpost.AddressChange{Move: pointer(bob.identity, recipient, bobAway), Show: true}
	must(away.Check(current, bob.deviceID, 1))
	back := dearpost.AddressChange{Move: pointer(bob.identity, bobNew, recipient), Show: false, Record: record(*change.Record, recipient, 4)}
	must(back.Check(*change.Record, bob.deviceID, 4))

	var refused []map[string]any
	refuse := func(why string, edit func(c *dearpost.AddressChange)) {
		c := change
		rec, set := *change.Record, *change.Settings
		c.Record, c.Settings = &rec, &set
		edit(&c)
		if c.Check(current, bob.deviceID, 1) == nil {
			panic("accepted: " + why)
		}
		refused = append(refused, map[string]any{"why": why, "change": hex(c)})
	}
	resign := func(r *dearpost.AddressRecord, edit func(r *dearpost.AddressRecord)) {
		r.Devices, r.Revoked = slices.Clone(r.Devices), slices.Clone(r.Revoked)
		edit(r)
		for i := range r.Devices {
			must(r.Devices[i].Sign(bob.identity))
		}
		must(r.Sign(bob.identity))
	}
	refuse("the pointer is signed by another identity key", func(c *dearpost.AddressChange) { c.Move = pointer(alice.identity, recipient, bobNew) })
	refuse("the pointer leaves another address", func(c *dearpost.AddressChange) { c.Move = pointer(bob.identity, "bobby@b.test", bobNew) })
	refuse("the pointer names another new address", func(c *dearpost.AddressChange) { c.Move = pointer(bob.identity, recipient, "bobby@b.test") })
	refuse("the record has another identity key", func(c *dearpost.AddressChange) {
		r, err := dearpost.NewRecord(alice.identity, bobNew, 1, nil, current.Revoked)
		must(err)
		c.Record, c.Settings = &r, nil
	})
	refuse("the record is version 2", func(c *dearpost.AddressChange) {
		resign(c.Record, func(r *dearpost.AddressRecord) { r.Version = 2 })
	})
	refuse("a device is missing", func(c *dearpost.AddressChange) {
		resign(c.Record, func(r *dearpost.AddressRecord) { r.Devices = r.Devices[:1] })
	})
	refuse("a device is added", func(c *dearpost.AddressChange) {
		resign(c.Record, func(r *dearpost.AddressRecord) {
			_, extra := device("watch", now)
			extra.Address = bobNew
			r.Devices = append(r.Devices, extra)
		})
	})
	refuse("the revoked device is listed again", func(c *dearpost.AddressChange) {
		resign(c.Record, func(r *dearpost.AddressRecord) {
			d := tablet
			d.Address = bobNew
			r.Devices = append(r.Devices, d)
		})
	})
	refuse("a device becomes active earlier", func(c *dearpost.AddressChange) {
		resign(c.Record, func(r *dearpost.AddressRecord) { r.Devices[1].ActiveFrom = now })
	})
	refuse("the list of revoked devices is shorter", func(c *dearpost.AddressChange) {
		resign(c.Record, func(r *dearpost.AddressRecord) { r.Revoked = nil })
	})
	refuse("the settings are version 2", func(c *dearpost.AddressChange) { c.Settings = settings(bobNew, 2, bob.deviceID, bob.device) })
	refuse("the settings are for the address left", func(c *dearpost.AddressChange) { c.Settings = settings(recipient, 1, bob.deviceID, bob.device) })
	refuse("settings without a record", func(c *dearpost.AddressChange) { c.Record = nil })
	refuse("a grant without a record", func(c *dearpost.AddressChange) { c.Record, c.Settings, c.Grant = nil, nil, []byte{1} })

	// What others get for the address left, and what they make of it.
	moved := dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressMoved, Move: &change.Move, Record: &current}
	var answers []map[string]any
	answer := func(why, address string, e dearpost.ErrorResponse, pinned *dearpost.HybridPublicKey) {
		c := map[string]any{"why": why, "address": address, "body": hex(e), "to": ""}
		if pinned != nil {
			c["pinned_identity"] = hex(*pinned)
		}
		if m, err := e.CheckMoved(address, pinned); err == nil {
			c["to"] = m.To
		}
		answers = append(answers, c)
	}
	bobKey, aliceKey := bob.identity.Public(), alice.identity.Public()
	answer("followed", recipient, moved, nil)
	answer("followed: the pinned key is the record's", recipient, moved, &bobKey)
	answer("another key is pinned for the contact", recipient, moved, &aliceKey)
	answer("an answer about another address", "bobby@b.test", moved, nil)
	forged := pointer(alice.identity, recipient, bobNew)
	answer("the pointer is signed by another key than the record", recipient, dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressMoved, Move: &forged, Record: &current}, nil)
	answer("no record", recipient, dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressMoved, Move: &change.Move}, nil)
	answer("no pointer", recipient, dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressMoved, Record: &current}, nil)
	otherAddress := pointer(bob.identity, "bobby@b.test", bobNew)
	answer("a pointer of another address", recipient, dearpost.ErrorResponse{Error: dearpost.ErrCodeAddressMoved, Move: &otherAddress, Record: &current}, nil)

	// Deletion.
	deletion, err := dearpost.NewAddressDeletion(bob.identity, recipient, at)
	must(err)
	var deletions []map[string]any
	deleting := func(why, address string, when int64, d dearpost.AddressDeletion) {
		deletions = append(deletions, map[string]any{"why": why, "address": address, "now": when, "deletion": hex(d), "ok": d.Verify(address, bobKey, time.Unix(when, 0)) == nil})
	}
	deleting("in time", recipient, now, deletion)
	deleting("5 minutes old", recipient, now+300, deletion)
	deleting("older than 5 minutes", recipient, now+301, deletion)
	deleting("more than 5 minutes in the future", recipient, now-301, deletion)
	deleting("asked at another address", bobNew, now, deletion)
	stranger, err := dearpost.NewAddressDeletion(alice.identity, recipient, at)
	must(err)
	deleting("signed by another key", recipient, now, stranger)

	// Notices to Bob's other devices.
	var notices []map[string]any
	notice := func(why string, n dearpost.AddressNotice) {
		notices = append(notices, map[string]any{"why": why, "item": hex(dearpost.InboxItem{Kind: dearpost.ItemAddress, Address: &n}), "ok": n.CheckShape() == nil})
	}
	id := seed("notice id", 16)
	changed := &dearpost.LookupResponse{Record: *change.Record}
	notice("changed", dearpost.AddressNotice{ID: id, Changed: changed})
	notice("moved to another post office", dearpost.AddressNotice{ID: id, Away: &away.Move})
	notice("to be deleted", dearpost.AddressNotice{ID: id, DeletesAt: now + 7*86400})
	notice("the deletion was cancelled", dearpost.AddressNotice{ID: id, Kept: true})
	notice("says nothing", dearpost.AddressNotice{ID: id})
	notice("says two things", dearpost.AddressNotice{ID: id, DeletesAt: now, Kept: true})

	// Alice tells Bob that she writes from a new address.
	aliceCert := alice.cert
	aliceCert.Address = aliceNew
	must(aliceCert.Sign(alice.identity))
	pair, err := dearpost.PrekeyPairFromSeed(seed("bob prekey", dearpost.KEMSeedSize))
	must(err)
	prekey := dearpost.Prekey{DeviceID: bob.deviceID, PrekeyID: 7, Kind: dearpost.PrekeyOneTime, Public: pair.Public}
	must(prekey.Sign(bob.device))
	letter := dearpost.NewMoveNotice(aliceNew, sender, recipient, at)
	letter.V = dearpost.Version
	env, err := dearpost.Seal(dearpost.SealOptions{Letter: letter, SenderCert: aliceCert, SenderKey: alice.device, Recipient: bob.record, Prekeys: []dearpost.Prekey{prekey}, Now: at})
	must(err)
	var letters []map[string]any
	discard := func(why string, edit func(l *dearpost.Letter)) {
		l := letter
		edit(&l)
		letters = append(letters, map[string]any{"why": why, "letter": hex(l)})
	}
	discard("a body", func(l *dearpost.Letter) { l.Body = "Hello" })
	discard("a photo", func(l *dearpost.Letter) {
		l.Photos = []dearpost.Photo{{MediaType: "image/jpeg", Data: []byte{1}}}
	})
	discard("an invitation token", func(l *dearpost.Letter) { l.InviteToken = seed("token", 16) })
	discard("no address left", func(l *dearpost.Letter) { l.MovedFrom = "" })
	discard("the address left is the new one", func(l *dearpost.Letter) { l.MovedFrom = aliceNew })
	discard("the address left is not normalized", func(l *dearpost.Letter) { l.MovedFrom = "Alice@a.test" })
	discard("moved_from in an ordinary letter", func(l *dearpost.Letter) { l.Type, l.Body = dearpost.LetterTypeLetter, "Hello" })

	// Acceptances of letters between Alice and Bob around their changes.
	const day = 86400
	acc := func(from, to, office string, expires uint64) dearpost.Acceptance {
		return dearpost.Acceptance{V: dearpost.Version, From: from, To: to, Office: office, Expires: expires / day * day, Tag: seed("tag "+from+to+office, 20)}
	}
	var keeps []map[string]any
	keep := func(why string, held, received []dearpost.Acceptance, signers, mine []string) {
		c := map[string]any{"why": why, "held": hexes(held), "received": hexes(received), "signers": signers, "mine": mine}
		got, err := dearpost.KeepAcceptancesOf(held, received, signers, mine, at)
		c["forged"] = err != nil
		c["kept"] = hexes(got)
		keeps = append(keeps, c)
	}
	before := []dearpost.Acceptance{acc(sender, recipient, "a.test", now+300*day), acc(sender, recipient, "b.test", now+300*day)}
	after := []dearpost.Acceptance{acc(aliceNew, recipient, "a.test", now+300*day), acc(aliceNew, recipient, "b.test", now+300*day)}
	fromBob := []dearpost.Acceptance{acc(sender, bobAway, "a.test", now+300*day), acc(sender, bobAway, "c.test", now+300*day)}
	keep("Alice moved and has not written since", before, nil, []string{aliceNew, sender}, []string{recipient})
	keep("Alice writes from the new address", before, after, []string{aliceNew, sender}, []string{recipient})
	keep("a letter sealed before Bob moved", nil, before, []string{sender}, []string{bobAway, recipient})
	keep("the first letter to Bob's new address replaces both", before, fromBob, []string{sender}, []string{bobAway, recipient})
	keep("the letter is signed from another address than the post offices name", before, before, []string{aliceNew, sender}, []string{recipient})
	keep("a letter to an address that was never Bob's", nil, []dearpost.Acceptance{acc(sender, "bobby@b.test", "b.test", now+300*day)}, []string{sender}, []string{recipient})

	left := uint64(2)
	// Changes to the person's own hosted domains are counted apart: none
	// left of the others, 9 left of those.
	noneLeft, ownLeft := uint64(0), uint64(9)
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(map[string]any{
		"description":    "Changing and deleting an address (PROTOCOL.md, sections 6.8 and 6.9). Alice, Bob and Bob's prekey are those of v0.1.json. Byte strings are hex. Check signatures by verifying.",
		"now":            now,
		"current_record": hex(current),
		"asking_device":  hx(bob.deviceID),
		"change": map[string]any{
			"change":          hex(change),
			"pointer_signed":  hx(signedBytes(dearpost.TypeMovePointer, change.Move)),
			"record":          hex(*change.Record),
			"record_signed":   hx(signedBytes(dearpost.TypeAddressRecord, *change.Record)),
			"settings_signed": hx(signedBytes(dearpost.TypeAddressSettings, *change.Settings)),
		},
		"change_back":   map[string]any{"change": hex(back), "version": 4},
		"change_away":   map[string]any{"change": hex(away)},
		"refused":       refused,
		"move_request":  hex(dearpost.MoveRequest{Move: change.Move, Show: false}),
		"moved_answers": answers,
		"deletion": map[string]any{
			"deletion": hex(deletion),
			"signed":   hx(signedBytes(dearpost.TypeAddressDeletion, deletion)),
			"response": hex(dearpost.DeletionResponse{At: now + 7*86400}),
		},
		"deletions":        deletions,
		"notices":          notices,
		"move_notice":      map[string]any{"letter": hex(letter), "envelope": hex(env)},
		"discarded":        letters,
		"acceptances":      keeps,
		"settings_answers": []string{hex(dearpost.SettingsResponse{OldEmailHere: true, ChangesLeft: &left, Left: []dearpost.LeftAddress{{Address: bobNew, Show: true}, {Address: recipient}}, DeletesAt: now + 7*86400}), hex(dearpost.SettingsResponse{}), hex(dearpost.SettingsResponse{OldEmailHere: true, ChangesLeft: &noneLeft, OwnDomainChangesLeft: &ownLeft})},
	}))
}

func hexes(list []dearpost.Acceptance) []string {
	out := []string{}
	for _, a := range list {
		out = append(out, hx(dearpost.MustMarshal(a)))
	}
	return out
}
