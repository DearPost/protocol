package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
	"github.com/fxamacker/cbor/v2"
)

// The post office directory (PROTOCOL.md, section 15):
// testvectors/directory-v0.1.json.

type dirVectors struct {
	Description string `json:"description"`
	Keys        struct {
		// Directory are the three directory keys an app ships.
		Directory []dirKey `json:"directory"`
		// Unlisted is a key that no app ships.
		Unlisted  dirKey   `json:"unlisted"`
		Offices   []dirKey `json:"offices"`   // domain keys, named by first domain
		Witnesses []dirKey `json:"witnesses"` // keys of the witnesses that are not post offices
	} `json:"keys"`
	CheckTime    uint64           `json:"check_time"` // Unix time at which the cases are checked
	Directory    dirDocVector     `json:"directory"`
	Confirmation dirConfirmVector `json:"confirmation"`
	Cases        []dirCase        `json:"cases"`
}

type dirKey struct {
	Name        string `json:"name"`
	Seed        string `json:"seed"`        // 64 bytes
	Public      string `json:"public"`      // CBOR hybrid public key
	Fingerprint string `json:"fingerprint"` // SHA-256 of the public key's CBOR
	// Line is the key's line in a keys file of dearpost-directory, for the
	// directory keys.
	Line string `json:"line,omitempty"`
}

type dirDocVector struct {
	CBOR       string `json:"cbor"`
	Signed     string `json:"signed"` // what each signature covers
	Issued     uint64 `json:"issued"`
	ValidUntil uint64 `json:"valid_until"`
	// Signers are the directory keys whose signatures verify.
	Signers []string       `json:"signers"`
	Offices []dirOfficeVec `json:"offices"`
}

// dirConfirmVector is a confirmation of the directory by a.test.
type dirConfirmVector struct {
	CBOR   string `json:"cbor"`
	Signed string `json:"signed"` // what its signature covers
	Digest string `json:"digest"` // SHA-256 of the directory's signed bytes
	Time   uint64 `json:"time"`
}

// dirOfficeVec is what a client derives from an office of the directory.
type dirOfficeVec struct {
	Domain string `json:"domain"` // first domain
	// Quorum is how many of its listed witnesses must cosign its heads.
	Quorum int `json:"quorum"`
}

// dirCase is what a client fetches at check_time, a directory with its
// confirmations, while it holds another one (none if held is empty). Error
// is empty if the client accepts it, and otherwise one of invalid, version,
// signatures, future, expired, rollback. An accepted directory counts as the
// newest until fresh_until: its list is offered at registration before that
// time and not from it on.
type dirCase struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	CBOR        string `json:"cbor"`
	Held        string `json:"held,omitempty"`
	Error       string `json:"error"`
	FreshUntil  uint64 `json:"fresh_until,omitempty"`
}

// dirError names why a directory is refused, as in dirCase.
func dirError(err error) string {
	for _, e := range []struct {
		err  error
		name string
	}{
		{dearpost.ErrDirectoryInvalid, "invalid"},
		{dearpost.ErrDirectoryVersion, "version"},
		{dearpost.ErrDirectorySignatures, "signatures"},
		{dearpost.ErrDirectoryFuture, "future"},
		{dearpost.ErrDirectoryExpired, "expired"},
		{dearpost.ErrDirectoryNotNewer, "rollback"},
	} {
		if errors.Is(err, e.err) {
			return e.name
		}
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func dirSeedKey(label string) (*dearpost.SigningKey, dirKey) {
	s := seed("directory "+label, dearpost.SigningSeedSize)
	k, err := dearpost.SigningKeyFromSeed(s)
	must(err)
	return k, dirKey{Name: label, Seed: hx(s), Public: cborHex(k.Public()), Fingerprint: hx(k.Public().Fingerprint())}
}

const dirIssued = 1_900_000_000

// dirGeneric is a directory as a generic map, to change in ways the
// library refuses to build.
type dirGeneric map[string]any

func dirOf(d dearpost.Directory) dirGeneric {
	d.Sigs = nil
	var m dirGeneric
	must(dearpost.Unmarshal(dearpost.MustMarshal(d), &m))
	delete(m, "sigs")
	return m
}

// office returns the office entry at position i, to change it.
func (m dirGeneric) office(i int) map[any]any { return m["offices"].([]any)[i].(map[any]any) }

// sign signs the map with each key in turn, over its encoding without
// "sigs", and returns the encoding with the signatures.
func (m dirGeneric) sign(keys ...*dearpost.SigningKey) []byte {
	delete(m, "sigs")
	msg := append([]byte("DearPost-v0.1:directory\x00"), dearpost.MustMarshal(m)...)
	sigs := []dearpost.DirectorySignature{}
	for _, k := range keys {
		sig, err := k.SignRaw(msg)
		must(err)
		sigs = append(sigs, dearpost.DirectorySignature{Key: k.Public().Fingerprint(), Sig: sig})
	}
	m["sigs"] = sigs
	out := dearpost.MustMarshal(m)
	delete(m, "sigs")
	return out
}

// signMap signs a generic map as an object of a type, with "sig" added.
func signMap(m map[string]any, typ string, k *dearpost.SigningKey) map[string]any {
	sig, err := k.SignRaw(append([]byte("DearPost-v0.1:"+typ+"\x00"), dearpost.MustMarshal(m)...))
	must(err)
	m["sig"] = sig
	return m
}

func genDirectory(w io.Writer) {
	var out dirVectors
	out.Description = "DearPost v0.1 post office directory (PROTOCOL.md, section 15). Byte strings are hex. Signatures contain ML-DSA, so check them by verifying."
	var dirKeys []*dearpost.SigningKey
	var shipped []dearpost.HybridPublicKey
	for _, name := range []string{"k1", "k2", "k3"} {
		k, v := dirSeedKey(name)
		v.Line = name + " " + dearpost.B64(dearpost.MustMarshal(k.Public()))
		dirKeys, shipped = append(dirKeys, k), append(shipped, k.Public())
		out.Keys.Directory = append(out.Keys.Directory, v)
	}
	unlisted, uv := dirSeedKey("unlisted")
	out.Keys.Unlisted = uv
	offices := map[string]*dearpost.SigningKey{}
	for _, d := range []string{"a.test", "b.test", "c.test", "d.test"} {
		k, v := dirSeedKey(d)
		offices[d] = k
		out.Keys.Offices = append(out.Keys.Offices, v)
	}
	witnesses := map[string]*dearpost.SigningKey{}
	for _, d := range []string{"w1.test", "w2.test", "w3.test"} {
		k, v := dirSeedKey(d)
		witnesses[d] = k
		out.Keys.Witnesses = append(out.Keys.Witnesses, v)
	}

	office := func(domains []string, operator string, witnesses []string) dearpost.DirectoryOffice {
		o := dearpost.DirectoryOffice{Domains: domains, DomainKeyFingerprint: offices[domains[0]].Public().Fingerprint(), Country: "SK", Operator: operator,
			PrivacyPolicy: "https://" + domains[0] + "/privacy/", Limits: "https://" + domains[0] + "/limits/", Witnesses: witnesses}
		for _, d := range domains {
			o.AbuseContacts = append(o.AbuseContacts, "abuse@"+d)
		}
		return o
	}
	base := func(issued, validUntil uint64) dearpost.Directory {
		return dearpost.Directory{
			V: dearpost.Version, Issued: issued, ValidUntil: validUntil,
			Offices: []dearpost.DirectoryOffice{
				// a.test and b.test are run by one operator and witness
				// each other: a head needs 1 of 1.
				office([]string{"a.test", "a2.test"}, "Example Mail", []string{"b.test"}),
				office([]string{"b.test"}, "Example Mail", []string{"a.test"}),
				// c.test has three witnesses: a head needs 2 of 3.
				office([]string{"c.test"}, "Other Mail", []string{"w1.test", "w2.test", "w3.test"}),
				// d.test has two: a head needs both.
				office([]string{"d.test"}, "Fourth Mail", []string{"w1.test", "w3.test"}),
			},
			ConfirmedBy: []string{"a.test", "b.test"},
			Witnesses: []dearpost.DirectoryWitness{
				{Domain: "a.test", Operator: "Example Mail", Key: offices["a.test"].Public()},
				{Domain: "b.test", Operator: "Example Mail", Key: offices["b.test"].Public()},
				{Domain: "w1.test", Operator: "Witness One", Key: witnesses["w1.test"].Public()},
				{Domain: "w2.test", Operator: "Witness Two", Key: witnesses["w2.test"].Public()},
				{Domain: "w3.test", Operator: "Witness One", Key: witnesses["w3.test"].Public()},
			},
		}
	}
	const day = 86400
	const month = 30 * day
	const longest = 400 * day
	check := uint64(dirIssued + day)
	out.CheckTime = check

	// The directory, built and signed as the maintainers do.
	data, err := dearpost.BuildDirectory(base(dirIssued, dirIssued+month))
	must(err)
	for _, k := range dirKeys[:2] {
		data, err = dearpost.SignDirectory(data, k)
		must(err)
	}
	d, err := dearpost.ParseDirectory(data)
	must(err)
	out.Directory = dirDocVector{CBOR: hx(data), Signed: hx(d.SignedBytes()), Issued: d.Issued, ValidUntil: d.ValidUntil}
	for _, i := range d.Signers(shipped) {
		out.Directory.Signers = append(out.Directory.Signers, out.Keys.Directory[i].Name)
	}
	for _, o := range d.Offices {
		out.Directory.Offices = append(out.Directory.Offices, dirOfficeVec{Domain: o.Domains[0], Quorum: kt.Majority(len(o.Witnesses))})
	}

	confirm := func(doc []byte, by string, at uint64) dearpost.DirectoryConfirmation {
		d, err := dearpost.ParseDirectory(doc)
		must(err)
		c, err := dearpost.ConfirmDirectory(d, offices[by], time.Unix(int64(at), 0))
		must(err)
		return c
	}
	conf := confirm(data, "a.test", dirIssued+60)
	out.Confirmation = dirConfirmVector{CBOR: cborHex(conf), Digest: hx(d.Digest()), Time: conf.Time,
		Signed: hx(append([]byte("DearPost-v0.1:directory-confirmation\x00"), dearpost.MustMarshal(map[string]any{"v": conf.V, "directory": conf.Directory, "time": conf.Time, "key": conf.Key})...))}

	// answer encodes a directory with confirmations as they are given.
	answer := func(doc []byte, confirmations ...any) []byte {
		if confirmations == nil {
			confirmations = []any{}
		}
		return dearpost.MustMarshal(map[string]any{"directory": doc, "confirmations": confirmations})
	}
	// answered adds a case of an answer as it is, and add one of a
	// directory without confirmations.
	answered := func(name, desc string, doc, held []byte, want string) {
		out.Cases = append(out.Cases, dirCase{Name: name, Description: desc, CBOR: hx(doc), Held: hx(held), Error: want})
	}
	add := func(name, desc string, doc, held []byte, want string) {
		if held != nil {
			held = answer(held)
		}
		answered(name, desc, answer(doc), held, want)
	}
	signed := func(d dearpost.Directory) []byte { return dirOf(d).sign(dirKeys[0], dirKeys[1]) }
	k1, k2, k3 := dirKeys[0], dirKeys[1], dirKeys[2]
	add("valid", "The directory above, signed by k1 and k2, without confirmations: it counts as the newest for 30 days after it was issued.", data, nil, "")
	add("newer", "The directory above, while the client holds one issued a second earlier.", data, signed(base(dirIssued-1, dirIssued+month)), "")

	m := dirOf(base(dirIssued, dirIssued+month))
	m["later"] = map[string]any{"note": "a field of a later version"}
	m.office(0)["onion"] = "a.example.onion"
	m["witnesses"].([]any)[2].(map[any]any)["since"] = uint64(2026)
	add("unknown-fields", "Fields this version does not know, at the top, in an office and in a witness, signed by k1 and k3: they are covered by the signatures and ignored.", m.sign(k1, k3), nil, "")

	add("issued-five-minutes-ahead", "Issued 300 seconds after check_time: within the clock skew.", dirOf(base(check+300, check+300+month)).sign(k2, k3), nil, "")
	add("one-signature", "Signed by k1 only.", dirOf(base(dirIssued, dirIssued+month)).sign(k1), nil, "signatures")
	add("same-key-twice", "Signed twice by k1: one key counts once.", dirOf(base(dirIssued, dirIssued+month)).sign(k1, k1), nil, "signatures")
	add("unlisted-key", "Signed by k1 and by a key the app does not ship.", dirOf(base(dirIssued, dirIssued+month)).sign(k1, unlisted), nil, "signatures")

	// k2's signature is over another document.
	other := dirOf(base(dirIssued, dirIssued+month-1))
	var os2 struct {
		Sigs []dearpost.DirectorySignature `cbor:"sigs"`
	}
	must(dearpost.Unmarshal(other.sign(k2), &os2))
	m = dirOf(base(dirIssued, dirIssued+month))
	var s1 struct {
		Sigs []dearpost.DirectorySignature `cbor:"sigs"`
	}
	must(dearpost.Unmarshal(m.sign(k1), &s1))
	m["sigs"] = append(s1.Sigs, os2.Sigs...)
	add("signature-of-another-directory", "Signed by k1, and with k2's signature of another directory.", dearpost.MustMarshal(m), nil, "signatures")

	add("expired", "valid_until is check_time.", dirOf(base(check-month, check)).sign(k1, k2), nil, "expired")
	add("issued-in-future", "Issued 301 seconds after check_time.", dirOf(base(check+301, check+301+month)).sign(k1, k2), nil, "future")
	add("valid-too-long", "valid_until is 400 days and one second after issued.", signed(base(dirIssued, dirIssued+longest+1)), nil, "invalid")
	add("rollback", "The directory above, while the client holds one issued a second later.", data, signed(base(dirIssued+1, dirIssued+month)), "rollback")
	add("same-again", "The directory above, which the client holds already.", data, data, "rollback")
	add("same-time", "The directory above, while the client holds another one issued at the same time.", data, signed(base(dirIssued, dirIssued+month-1)), "rollback")

	m = dirOf(base(dirIssued, dirIssued+month))
	m.office(0)["witnesses"] = []string{"a.test"}
	add("witness-is-office", "a.test lists itself as its witness.", m.sign(k1, k2), nil, "invalid")

	bad := base(dirIssued, dirIssued+month)
	bad.Witnesses = append(bad.Witnesses, dearpost.DirectoryWitness{Domain: "w4.test", Operator: "Example Mail", Key: offices["a.test"].Public()})
	m = dirOf(bad)
	m.office(0)["witnesses"] = []string{"w4.test"}
	add("witness-key-is-office", "a.test lists as its witness w4.test, whose key is a.test's domain key.", m.sign(k1, k2), nil, "invalid")

	m = dirOf(base(dirIssued, dirIssued+month))
	m.office(1)["witnesses"] = []string{}
	add("no-witness", "b.test lists no witness.", m.sign(k1, k2), nil, "invalid")

	m = dirOf(base(dirIssued, dirIssued+month))
	m.office(0)["abuse_contacts"] = []string{"abuse@a.test"}
	add("missing-abuse-contact", "a.test lists no abuse contact for a2.test.", m.sign(k1, k2), nil, "invalid")

	m = dirOf(base(dirIssued, dirIssued+month))
	m["v"] = "0.2"
	add("unknown-version", "\"v\" is \"0.2\".", m.sign(k1, k2), nil, "version")

	add("not-deterministic", "The directory above with its top-level entries in reverse order.", reversedMap(data), nil, "invalid")

	m = dirOf(base(dirIssued, dirIssued+month))
	m["confirmed_by"] = []string{}
	add("no-confirmer", "The directory names no confirmer.", m.sign(k1, k2), nil, "invalid")
	m = dirOf(base(dirIssued, dirIssued+month))
	m["confirmed_by"] = []string{"a.test", "c.test"}
	add("confirmer-is-no-witness", "The directory names a confirmer that is not one of its witnesses, so nobody has its key.", m.sign(k1, k2), nil, "invalid")

	// A directory signed 100 days ago, which its confirmers keep fresh.
	old := base(check-100*day, check+265*day)
	oldDoc := signed(old)
	answered("confirmed", "Issued 100 days ago; a.test confirmed it 2 days ago and b.test 5 days ago. Both are needed, so it counts for 30 days from the earlier of the two.",
		answer(oldDoc, confirm(oldDoc, "a.test", check-2*day), confirm(oldDoc, "b.test", check-5*day)), nil, "")
	answered("one-confirmation", "Issued 100 days ago; only a.test confirmed it. The client keeps the directory, whose requirements hold, but offers no list from it.",
		answer(oldDoc, confirm(oldDoc, "a.test", check-2*day)), nil, "")
	answered("one-confirmer-twice", "a.test confirmed it twice: one confirmer counts once.",
		answer(oldDoc, confirm(oldDoc, "a.test", check-2*day), confirm(oldDoc, "a.test", check-3*day)), nil, "")
	answered("newest-of-a-confirmer", "a.test and b.test confirmed it twice: the newest of each counts.",
		answer(oldDoc, confirm(oldDoc, "a.test", check-20*day), confirm(oldDoc, "b.test", check-3*day), confirm(oldDoc, "a.test", check-4*day), confirm(oldDoc, "b.test", check-25*day)), nil, "")
	answered("confirmed-too-long-ago", "b.test confirmed it 30 days ago: the list is no longer offered from this second on.",
		answer(oldDoc, confirm(oldDoc, "a.test", check-2*day), confirm(oldDoc, "b.test", check-month)), nil, "")
	stranger := confirm(oldDoc, "b.test", check-day)
	stranger.Key = offices["c.test"].Public().Fingerprint()
	resign := func(c dearpost.DirectoryConfirmation, k *dearpost.SigningKey) map[string]any {
		m := map[string]any{"v": c.V, "directory": c.Directory, "time": c.Time, "key": c.Key}
		return signMap(m, "directory-confirmation", k)
	}
	answered("not-a-confirmer", "c.test is a listed post office, but the directory does not name it as a confirmer: its confirmation does not count.",
		answer(oldDoc, confirm(oldDoc, "a.test", check-day), resign(stranger, offices["c.test"])), nil, "")
	answered("forged-confirmation", "b.test's confirmation is signed by c.test: it does not count.",
		answer(oldDoc, confirm(oldDoc, "a.test", check-day), resign(confirm(oldDoc, "b.test", check-day), offices["c.test"])), nil, "")
	answered("confirmation-of-another-directory", "b.test confirmed the directory above, not this one.",
		answer(oldDoc, confirm(oldDoc, "a.test", check-day), confirm(data, "b.test", check-day+60)), nil, "")
	answered("confirmed-in-future", "b.test's confirmation is of 301 seconds after check_time: it does not count yet.",
		answer(oldDoc, confirm(oldDoc, "a.test", check-day), confirm(oldDoc, "b.test", check+301)), nil, "")
	answered("confirmed-in-future-and-now", "The same with a confirmation by b.test of a day ago: the newest one that counts is that.",
		answer(oldDoc, confirm(oldDoc, "a.test", check-day), confirm(oldDoc, "b.test", check+301), confirm(oldDoc, "b.test", check-day)), nil, "")
	answered("confirmed-five-minutes-ahead", "b.test's confirmation is of 300 seconds after check_time: within the clock skew.",
		answer(oldDoc, confirm(oldDoc, "a.test", check), confirm(oldDoc, "b.test", check+300)), nil, "")
	answered("not-a-confirmation", "Next to the two confirmations stands something of a later version: it is ignored.",
		answer(oldDoc, map[string]any{"v": "0.2", "note": "of a later version"}, "text", confirm(oldDoc, "a.test", check-day), confirm(oldDoc, "b.test", check-day)), nil, "")
	extra := confirm(oldDoc, "b.test", check-day)
	answered("confirmation-with-unknown-field", "b.test's confirmation has a field this version does not know: the signature covers it, and it is ignored.",
		answer(oldDoc, confirm(oldDoc, "a.test", check-day), signMap(map[string]any{"v": extra.V, "directory": extra.Directory, "time": extra.Time, "key": extra.Key, "later": "a field of a later version"}, "directory-confirmation", offices["b.test"])), nil, "")
	three := old
	three.ConfirmedBy = []string{"a.test", "b.test", "w1.test"}
	threeDoc := signed(three)
	w1, err := dearpost.ParseDirectory(threeDoc)
	must(err)
	byW1, err := dearpost.ConfirmDirectory(w1, witnesses["w1.test"], time.Unix(int64(check-9*day), 0))
	must(err)
	answered("two-of-three", "Three confirmers, one of which did not confirm: two are a majority.",
		answer(threeDoc, confirm(threeDoc, "a.test", check-4*day), byW1), nil, "")
	ending := base(check-390*day, check+10*day)
	endingDoc := signed(ending)
	answered("validity-ends-first", "Confirmed yesterday, but valid for 10 more days only: a directory never counts past valid_until.",
		answer(endingDoc, confirm(endingDoc, "a.test", check-day), confirm(endingDoc, "b.test", check-day)), nil, "")
	before := answer(oldDoc, confirm(oldDoc, "a.test", check-9*day), confirm(oldDoc, "b.test", check-9*day))
	after := answer(oldDoc, confirm(oldDoc, "a.test", check-2*day), confirm(oldDoc, "b.test", check-2*day))
	answered("confirmed-later", "The directory the client holds, with later confirmations.", after, before, "")
	answered("confirmed-earlier", "The directory the client holds, with earlier confirmations, as from a mirror that lags.", before, after, "rollback")
	answered("newer-not-confirmed", "A newer directory without confirmations, while the client holds an older one that is confirmed.", answer(data), after, "")
	many := make([]any, 17)
	for i := range many {
		many[i] = "x"
	}
	answered("too-many-confirmations", "17 confirmations.", answer(data, many...), nil, "invalid")
	answered("no-confirmations-field", "\"confirmations\" is missing.", dearpost.MustMarshal(map[string]any{"directory": data}), nil, "invalid")
	answered("directory-alone", "The directory itself, not within an answer.", data, nil, "invalid")

	// Every case is what the reference implementation says.
	now := time.Unix(int64(check), 0)
	for i, c := range out.Cases {
		var held *dearpost.ConfirmedDirectory
		if c.Held != "" {
			held, err = dearpost.ParseConfirmedDirectory(unhexMust(c.Held))
			must(err)
		}
		got, err := dearpost.AcceptDirectory(unhexMust(c.CBOR), shipped, now, held)
		if e := dirError(err); e != c.Error {
			panic("directory case " + c.Name + ": " + e)
		}
		if err == nil {
			out.Cases[i].FreshUntil = got.FreshUntil(now)
		}
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	must(enc.Encode(out))
}

// reversedMap encodes a CBOR map of text keys with its entries in reverse
// order of their keys.
func reversedMap(data []byte) []byte {
	var m map[string]cbor.RawMessage
	must(dearpost.Unmarshal(data, &m))
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		return bytes.Compare(dearpost.MustMarshal(b), dearpost.MustMarshal(a))
	})
	if len(keys) >= 24 {
		panic("map too long")
	}
	out := []byte{0xa0 | byte(len(keys))}
	for _, k := range keys {
		out = append(out, dearpost.MustMarshal(k)...)
		out = append(out, m[k]...)
	}
	return out
}

func genDirectoryFile(path string) {
	if path == "" || path == "-" {
		genDirectory(os.Stdout)
		return
	}
	var buf strings.Builder
	genDirectory(&buf)
	must(os.WriteFile(path, []byte(buf.String()), 0o644))
}
