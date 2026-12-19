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
	CheckTime uint64       `json:"check_time"` // Unix time at which the cases are checked
	Directory dirDocVector `json:"directory"`
	Cases     []dirCase    `json:"cases"`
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

// dirOfficeVec is what a client derives from an office of the directory.
type dirOfficeVec struct {
	Domain string `json:"domain"` // first domain
	// Quorum is how many of its listed witnesses must cosign its heads.
	Quorum int `json:"quorum"`
	// IndependentWitnesses is the field as listed; WitnessesIndependent is
	// computed from the operators; ShowIndependent is what apps show: both.
	IndependentWitnesses bool `json:"independent_witnesses"`
	WitnessesIndependent bool `json:"witnesses_independent"`
	ShowIndependent      bool `json:"show_independent"`
}

// dirCase is a directory a client fetches at check_time while it holds a
// directory issued at held_issued (none if 0). Error is empty if the
// client accepts it, and otherwise one of invalid, version, signatures,
// future, expired, rollback.
type dirCase struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	CBOR        string `json:"cbor"`
	HeldIssued  uint64 `json:"held_issued,omitempty"`
	Error       string `json:"error"`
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

	office := func(domains []string, operator string, witnesses []string, independent bool) dearpost.DirectoryOffice {
		o := dearpost.DirectoryOffice{Domains: domains, DomainKeyFingerprint: offices[domains[0]].Public().Fingerprint(), Country: "SK", Operator: operator,
			PrivacyPolicy: "https://" + domains[0] + "/privacy/", Limits: "https://" + domains[0] + "/limits/", Witnesses: witnesses, IndependentWitnesses: independent}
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
				// each other.
				office([]string{"a.test", "a2.test"}, "Example Mail", []string{"b.test"}, false),
				office([]string{"b.test"}, "Example Mail", []string{"a.test"}, false),
				// c.test has three witnesses of two other operators.
				office([]string{"c.test"}, "Other Mail", []string{"w1.test", "w2.test", "w3.test"}, true),
				// d.test claims independent witnesses, but both are of one
				// operator: apps do not show them as independent.
				office([]string{"d.test"}, "Fourth Mail", []string{"w1.test", "w3.test"}, true),
			},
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
		out.Directory.Offices = append(out.Directory.Offices, dirOfficeVec{Domain: o.Domains[0], Quorum: kt.Majority(len(o.Witnesses)),
			IndependentWitnesses: o.IndependentWitnesses, WitnessesIndependent: d.WitnessesIndependent(o), ShowIndependent: d.Independent(o)})
	}

	add := func(name, desc string, doc []byte, held uint64, want string) {
		out.Cases = append(out.Cases, dirCase{Name: name, Description: desc, CBOR: hx(doc), HeldIssued: held, Error: want})
	}
	k1, k2, k3 := dirKeys[0], dirKeys[1], dirKeys[2]
	add("valid", "The directory above, signed by k1 and k2.", data, 0, "")
	add("newer", "The directory above, while the client holds one issued a second earlier.", data, dirIssued-1, "")

	m := dirOf(base(dirIssued, dirIssued+month))
	m["later"] = map[string]any{"note": "a field of a later version"}
	m.office(0)["onion"] = "a.example.onion"
	m["witnesses"].([]any)[2].(map[any]any)["since"] = uint64(2026)
	add("unknown-fields", "Fields this version does not know, at the top, in an office and in a witness, signed by k1 and k3: they are covered by the signatures and ignored.", m.sign(k1, k3), 0, "")

	add("issued-five-minutes-ahead", "Issued 300 seconds after check_time: within the clock skew.", dirOf(base(check+300, check+300+month)).sign(k2, k3), 0, "")
	add("one-signature", "Signed by k1 only.", dirOf(base(dirIssued, dirIssued+month)).sign(k1), 0, "signatures")
	add("same-key-twice", "Signed twice by k1: one key counts once.", dirOf(base(dirIssued, dirIssued+month)).sign(k1, k1), 0, "signatures")
	add("unlisted-key", "Signed by k1 and by a key the app does not ship.", dirOf(base(dirIssued, dirIssued+month)).sign(k1, unlisted), 0, "signatures")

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
	add("signature-of-another-directory", "Signed by k1, and with k2's signature of another directory.", dearpost.MustMarshal(m), 0, "signatures")

	add("expired", "valid_until is check_time.", dirOf(base(check-month, check)).sign(k1, k2), 0, "expired")
	add("issued-in-future", "Issued 301 seconds after check_time.", dirOf(base(check+301, check+301+month)).sign(k1, k2), 0, "future")
	add("valid-too-long", "valid_until is 30 days and one second after issued.", dirOf(base(dirIssued, dirIssued+month+1)).sign(k1, k2), 0, "invalid")
	add("rollback", "The directory above, while the client holds one issued at the same time.", data, dirIssued, "rollback")

	m = dirOf(base(dirIssued, dirIssued+month))
	m.office(0)["witnesses"] = []string{"a.test"}
	add("witness-is-office", "a.test lists itself as its witness.", m.sign(k1, k2), 0, "invalid")

	bad := base(dirIssued, dirIssued+month)
	bad.Witnesses = append(bad.Witnesses, dearpost.DirectoryWitness{Domain: "w4.test", Operator: "Example Mail", Key: offices["a.test"].Public()})
	m = dirOf(bad)
	m.office(0)["witnesses"] = []string{"w4.test"}
	add("witness-key-is-office", "a.test lists as its witness w4.test, whose key is a.test's domain key.", m.sign(k1, k2), 0, "invalid")

	m = dirOf(base(dirIssued, dirIssued+month))
	m.office(1)["witnesses"] = []string{}
	add("no-witness", "b.test lists no witness.", m.sign(k1, k2), 0, "invalid")

	m = dirOf(base(dirIssued, dirIssued+month))
	m.office(0)["abuse_contacts"] = []string{"abuse@a.test"}
	add("missing-abuse-contact", "a.test lists no abuse contact for a2.test.", m.sign(k1, k2), 0, "invalid")

	m = dirOf(base(dirIssued, dirIssued+month))
	m["v"] = "0.2"
	add("unknown-version", "\"v\" is \"0.2\".", m.sign(k1, k2), 0, "version")

	add("not-deterministic", "The directory above with its top-level entries in reverse order.", reversedMap(data), 0, "invalid")

	// Every case is what the reference implementation says.
	for _, c := range out.Cases {
		var held *dearpost.Directory
		if c.HeldIssued != 0 {
			held = &dearpost.Directory{Issued: c.HeldIssued}
		}
		_, err := dearpost.AcceptDirectory(unhexMust(c.CBOR), shipped, time.Unix(int64(check), 0), held)
		if got := dirError(err); got != c.Error {
			panic("directory case " + c.Name + ": " + got)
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
