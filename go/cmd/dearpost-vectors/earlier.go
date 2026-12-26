package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Vectors of the earlier envelopes a letter names (testvectors/
// earlier-v0.1.json, PROTOCOL.md, sections 7.1.3 and 7.3): a signed letter
// from Alice to Bob that names two, what a reader takes from lists that
// break a rule, letters a reader discards because they carry the field, and
// what a device does with letters that come one after another. Every case
// states its result by hand, and genEarlier panics if the reference
// implementation disagrees.

// earlierID is an envelope id of the vectors by its name.
func earlierID(name string) []byte {
	return seed("earlier envelope id "+name, dearpost.EnvelopeIDSize)
}

// earlierLetter encodes a letter of the given type from Alice to Bob that
// carries value as "earlier", whatever it is.
func earlierLetter(typ string, value any) []byte {
	l := map[string]any{"v": dearpost.Version, "type": typ, "from": sender, "to": recipient, "written": uint64(created + 60), "body": "Dear Bob", "photos": []any{}, "earlier": value}
	switch typ {
	case dearpost.LetterTypeMove:
		l["moved_from"], l["body"] = "alice@old.test", ""
	case dearpost.LetterTypeDeviceSetup:
		l["from"], l["body"] = recipient, ""
		l["recovery_root"] = seed("recovery root", 32)
	}
	return dearpost.MustMarshal(l)
}

func idsHex(ids [][]byte) []string {
	out := []string{}
	for _, id := range ids {
		out = append(out, hx(id))
	}
	return out
}

func genEarlier() {
	bob := makeParty(recipient, "bob")
	alice := makeParty(sender, "alice")
	carol := makeParty("carol@c.test", "carol")
	prekeySeed := seed("bob prekey", dearpost.KEMSeedSize)
	pair, err := dearpost.PrekeyPairFromSeed(prekeySeed)
	must(err)
	prekey := dearpost.Prekey{DeviceID: bob.deviceID, PrekeyID: 7, Kind: dearpost.PrekeyOneTime, Public: pair.Public}
	must(prekey.Sign(bob.device))

	// The letter, written at created+60 and sealed anew a month later.
	const body = "Dear Bob,\nthis letter waited a month for a connection."
	const sealedAnew = created + 30*86400
	letter := dearpost.Letter{V: dearpost.Version, Type: dearpost.LetterTypeLetter, From: sender, To: recipient, Written: created + 60, Body: body, Photos: []dearpost.Photo{},
		Earlier: dearpost.EarlierEnvelopes{earlierID("A"), earlierID("B")}}
	env, err := dearpost.Seal(dearpost.SealOptions{
		Letter: letter, SenderCert: alice.cert, SenderKey: alice.device, Recipient: bob.record,
		Prekeys: []dearpost.Prekey{prekey}, Now: time.Unix(sealedAnew, 0), EnvelopeID: earlierID("C"),
	})
	must(err)
	opened, err := dearpost.Open(env, recipient, bob.deviceID, func(id uint64) ([]byte, bool) { return prekeySeed, id == 7 })
	must(err)
	signed, err := dearpost.SignedBytesOf(dearpost.TypeSignedLetter, opened.Signed)
	must(err)

	a, b := earlierID("A"), earlierID("B")
	eight := func(n int) []any {
		var out []any
		for i := range n {
			out = append(out, earlierID(fmt.Sprint("many ", i)))
		}
		return out
	}
	readerCases := []struct {
		why   string
		value any
		names int // how many of the value's ids count: all or none
	}{
		{"one id", []any{a}, 1},
		{"two ids", []any{a, b}, 2},
		{"eight ids", eight(8), 8},
		{"nine ids: absent", eight(9), 0},
		{"an empty list: absent", []any{}, 0},
		{"an id of 15 bytes: absent, the good one included", []any{a, b[:15]}, 0},
		{"an id of 17 bytes: absent", []any{append(append([]byte{}, a...), 0)}, 0},
		{"an id as text: absent", []any{a, "earlier"}, 0},
		{"an id that is null: absent", []any{a, nil}, 0},
		{"a list in the list: absent", []any{[]any{a}}, 0},
		{"one id, not in a list: absent", a, 0},
		{"a map: absent", map[string]any{"id": a}, 0},
		{"null: absent", nil, 0},
		{"a number: absent", uint64(1), 0},
	}
	var reader []map[string]any
	for _, c := range readerCases {
		raw := earlierLetter(dearpost.LetterTypeLetter, c.value)
		var l dearpost.Letter
		must(dearpost.Unmarshal(raw, &l))
		if len(l.Earlier) != c.names {
			panic(fmt.Sprintf("reader %q: names %d, want %d", c.why, len(l.Earlier), c.names))
		}
		reader = append(reader, map[string]any{"why": c.why, "letter": hx(raw), "names": idsHex(l.Earlier)})
	}

	var discarded []map[string]any
	for _, d := range []struct {
		why, typ string
		value    any
	}{
		{"a move notice that names an envelope", dearpost.LetterTypeMove, []any{a}},
		{"a move notice with an empty list", dearpost.LetterTypeMove, []any{}},
		{"a move notice with null", dearpost.LetterTypeMove, nil},
		{"a device setup that names an envelope", dearpost.LetterTypeDeviceSetup, []any{a}},
		{"a device setup with null", dearpost.LetterTypeDeviceSetup, nil},
	} {
		raw := earlierLetter(d.typ, d.value)
		var l dearpost.Letter
		must(dearpost.Unmarshal(raw, &l))
		discarded = append(discarded, map[string]any{"why": d.why, "letter": hx(raw)})
	}

	// Letters that come one after another. from: whose identity key signed
	// the letter; own: it comes from another own device, not from the post
	// office. result is what the device does with a letter from the post
	// office.
	type arrival struct {
		from    string
		id      string
		earlier []string
		own     bool
		result  dearpost.Taken
	}
	const (
		fresh  = dearpost.TakenNew
		repeat = dearpost.TakenRepeat
		cp     = dearpost.TakenCopy
	)
	seenCases := []struct {
		why   string
		steps []arrival
	}{
		{"the first envelope arrived after all: the second is a copy", []arrival{
			{"alice", "A", nil, false, fresh}, {"alice", "B", []string{"A"}, false, cp}}},
		{"the first never arrived: the second shows", []arrival{
			{"alice", "B", []string{"A"}, false, fresh}}},
		{"the second overtakes the first: the first is discarded, and never written as deleted", []arrival{
			{"alice", "B", []string{"A"}, false, fresh}, {"alice", "A", nil, false, repeat}}},
		{"three envelopes, the third names both", []arrival{
			{"alice", "A", nil, false, fresh}, {"alice", "B", []string{"A"}, false, cp}, {"alice", "C", []string{"A", "B"}, false, cp}}},
		{"the third names only a copy that was discarded", []arrival{
			{"alice", "A", nil, false, fresh}, {"alice", "B", []string{"A"}, false, cp}, {"alice", "C", []string{"B"}, false, cp}}},
		{"the third names an envelope that only the second named", []arrival{
			{"alice", "B", []string{"A"}, false, fresh}, {"alice", "C", []string{"A"}, false, repeat}}},
		{"the same envelope twice", []arrival{
			{"alice", "A", nil, false, fresh}, {"alice", "A", nil, false, repeat}}},
		{"a letter that names its own envelope shows, once", []arrival{
			{"alice", "A", []string{"A"}, false, fresh}, {"alice", "A", []string{"A"}, false, repeat}}},
		{"a stranger names an envelope of somebody else that is still to come: both show", []arrival{
			{"carol", "X", []string{"A"}, false, fresh}, {"alice", "A", nil, false, fresh}}},
		{"a stranger names an envelope of somebody else that came: both show, and nothing is deleted", []arrival{
			{"alice", "A", nil, false, fresh}, {"carol", "X", []string{"A"}, false, fresh}, {"alice", "B", []string{"A"}, false, cp}}},
		{"another own device has the first: the second, from the post office, is a copy", []arrival{
			{"alice", "A", nil, true, fresh}, {"alice", "B", []string{"A"}, false, cp}}},
		{"another own device brings the first after the second: it is taken", []arrival{
			{"alice", "B", []string{"A"}, false, fresh}, {"alice", "A", nil, true, fresh}, {"alice", "C", []string{"A", "B"}, false, cp}}},
	}
	names := map[dearpost.Taken]string{fresh: "new", repeat: "repeat", cp: "copy"}
	parties := map[string]party{"alice": alice, "carol": carol}
	var seen []map[string]any
	for _, c := range seenCases {
		var s dearpost.SeenEnvelopes
		steps := []map[string]any{}
		for i, a := range c.steps {
			p := parties[a.from]
			var ids [][]byte
			for _, e := range a.earlier {
				ids = append(ids, earlierID(e))
			}
			step := map[string]any{"from": p.cert.Address, "sender": hx(p.identity.Public().Fingerprint()), "envelope_id": hx(earlierID(a.id)), "earlier": idsHex(ids)}
			if a.own {
				s.Have(p.identity.Public(), earlierID(a.id))
				step["own_device"] = true
			} else {
				got := s.Take(dearpost.SignedLetter{Letter: dearpost.Letter{Type: dearpost.LetterTypeLetter, Earlier: ids}, SenderCert: p.cert, EnvelopeID: earlierID(a.id)})
				if got != a.result {
					panic(fmt.Sprintf("seen %q, step %d: %s, want %s", c.why, i, names[got], names[a.result]))
				}
				step["result"] = names[got]
			}
			steps = append(steps, step)
		}
		seen = append(seen, map[string]any{"why": c.why, "steps": steps})
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(map[string]any{
		"description": "Earlier envelopes a letter names (PROTOCOL.md, sections 7.1.3 and 7.3). Alice, Bob and Bob's prekey (id 7) are those of v0.1.json. Byte strings are hex. Check signatures by verifying.",
		"now":         sealedAnew,
		"letter": map[string]any{
			"from": sender, "to": recipient, "written": created + 60, "body": body,
			"earlier":       idsHex(letter.Earlier),
			"cbor":          hx(dearpost.MustMarshal(letter)),
			"signed_letter": hx(opened.Signed.Bytes()),
			"signed":        hx(signed),
			"envelope":      hx(dearpost.MustMarshal(env)),
		},
		"reader":    reader,
		"discarded": discarded,
		"seen":      seen,
	}))
}
