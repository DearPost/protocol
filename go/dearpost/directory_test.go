package dearpost

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"
)

// dirFixture is a directory of three post offices with throwaway keys.
type dirFixture struct {
	keys    []*SigningKey // the directory keys
	public  []HybridPublicKey
	offices map[string]*SigningKey // domain keys by primary domain
	wit     map[string]*SigningKey // keys of witnesses that are not offices
	now     time.Time
}

func newDirFixture(t *testing.T) *dirFixture {
	t.Helper()
	f := &dirFixture{offices: map[string]*SigningKey{}, wit: map[string]*SigningKey{}, now: time.Unix(1_900_000_000, 0)}
	for range 3 {
		k, err := NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		f.keys = append(f.keys, k)
		f.public = append(f.public, k.Public())
	}
	for _, d := range []string{"a.test", "b.test", "c.test"} {
		f.offices[d], _ = NewSigningKey()
	}
	for _, d := range []string{"w1.test", "w2.test", "w3.test"} {
		f.wit[d], _ = NewSigningKey()
	}
	return f
}

// directory returns the fixture's directory: a.test and b.test are run by
// one operator and witness each other; c.test has three witnesses.
func (f *dirFixture) directory() Directory {
	office := func(domains []string, operator string, witnesses []string) DirectoryOffice {
		o := DirectoryOffice{Domains: domains, DomainKeyFingerprint: f.offices[domains[0]].Public().Fingerprint(), Country: "SK", Operator: operator,
			PrivacyPolicy: "https://" + domains[0] + "/privacy/", Limits: "https://" + domains[0] + "/limits/", Witnesses: witnesses}
		for _, d := range domains {
			o.AbuseContacts = append(o.AbuseContacts, "abuse@"+d)
		}
		return o
	}
	return Directory{
		V: Version, Issued: uint64(f.now.Unix()), ValidUntil: uint64(f.now.Add(MaxDirectoryValidity).Unix()),
		Offices: []DirectoryOffice{
			office([]string{"a.test", "a2.test"}, "Example Mail", []string{"b.test"}),
			office([]string{"b.test"}, "Example Mail", []string{"a.test"}),
			office([]string{"c.test"}, "Other Mail", []string{"w1.test", "w2.test", "w3.test"}),
		},
		Witnesses: []DirectoryWitness{
			{Domain: "a.test", Operator: "Example Mail", Key: f.offices["a.test"].Public()},
			{Domain: "b.test", Operator: "Example Mail", Key: f.offices["b.test"].Public()},
			{Domain: "w1.test", Operator: "Witness One", Key: f.wit["w1.test"].Public()},
			{Domain: "w2.test", Operator: "Witness Two", Key: f.wit["w2.test"].Public()},
			{Domain: "w3.test", Operator: "Witness One", Key: f.wit["w3.test"].Public()},
		},
		ConfirmedBy: []string{"a.test", "b.test", "w1.test"},
	}
}

// answer encodes a directory as DirectoryURL answers it.
func answer(doc []byte, cs ...DirectoryConfirmation) []byte {
	if cs == nil {
		cs = []DirectoryConfirmation{}
	}
	return MustMarshal(map[string]any{"directory": doc, "confirmations": cs})
}

// accept is AcceptDirectory of a directory without confirmations.
func accept(doc []byte, keys []HybridPublicKey, now time.Time, held *ConfirmedDirectory) (*ConfirmedDirectory, error) {
	return AcceptDirectory(answer(doc), keys, now, held)
}

// signed builds d and signs it with the directory keys at the positions given.
func (f *dirFixture) signed(t *testing.T, d Directory, signers ...int) []byte {
	t.Helper()
	data, err := BuildDirectory(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range signers {
		if data, err = SignDirectory(data, f.keys[i]); err != nil {
			t.Fatal(err)
		}
	}
	return data
}

// generic returns the encoding of d as a generic map, to change it in ways
// BuildDirectory refuses.
func generic(t *testing.T, d Directory) map[string]any {
	t.Helper()
	var m map[string]any
	if err := Unmarshal(MustMarshal(directoryFields(d)), &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "sigs")
	return m
}

// signGeneric signs a generic map as a directory, over its deterministic
// encoding without "sigs", with each of keys in turn.
func signGeneric(t *testing.T, m map[string]any, keys ...*SigningKey) []byte {
	t.Helper()
	delete(m, "sigs")
	msg := append([]byte("DearPost-v0.1:directory\x00"), MustMarshal(m)...)
	sigs := []DirectorySignature{}
	for _, k := range keys {
		sig, err := k.SignRaw(msg)
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, DirectorySignature{Key: k.Public().Fingerprint(), Sig: sig})
	}
	m["sigs"] = sigs
	return MustMarshal(m)
}

func TestDirectoryRoundTrip(t *testing.T) {
	f := newDirFixture(t)
	data := f.signed(t, f.directory(), 0, 2)
	d, err := accept(data, f.public, f.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.Bytes(), data) || len(d.Sigs) != 2 {
		t.Fatal("directory changed on the way")
	}
	if got := d.Signers(f.public); !slices.Equal(got, []int{0, 2}) {
		t.Fatalf("signers %v", got)
	}
	// What the signatures cover is the document without "sigs", and does
	// not change as signatures are added.
	want := append([]byte("DearPost-v0.1:directory\x00"), MustMarshal(generic(t, f.directory()))...)
	if !bytes.Equal(d.SignedBytes(), want) {
		t.Fatal("signed bytes")
	}
	if _, err := SignDirectory(data, f.keys[2]); !errors.Is(err, ErrDirectorySignedBy) {
		t.Fatalf("second signature of one key: %v", err)
	}
	o, ok := d.Office("A2.test")
	if !ok || o.Domains[0] != "a.test" {
		t.Fatal("office by its second domain")
	}
	if _, ok := d.Office("w1.test"); ok {
		t.Fatal("a witness is not an office")
	}
}

func TestDirectorySignatures(t *testing.T) {
	f := newDirFixture(t)
	other, _ := NewSigningKey()
	m := generic(t, f.directory())
	for name, keys := range map[string][]*SigningKey{
		"one key":          {f.keys[0]},
		"one key twice":    {f.keys[1], f.keys[1]},
		"a key not listed": {f.keys[0], other},
	} {
		data := signGeneric(t, m, keys...)
		if _, err := accept(data, f.public, f.now, nil); !errors.Is(err, ErrDirectorySignatures) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A signature that does not verify is ignored, not fatal: two others
	// still count.
	data := signGeneric(t, m, f.keys[0], f.keys[1])
	d, _ := ParseDirectory(data)
	broken := *d
	broken.Sigs = slices.Clone(d.Sigs)
	broken.Sigs[1].Sig.Ed25519 = bytes.Clone(broken.Sigs[1].Sig.Ed25519)
	broken.Sigs[1].Sig.Ed25519[0] ^= 1
	m["sigs"] = broken.Sigs
	if _, err := accept(MustMarshal(m), f.public, f.now, nil); !errors.Is(err, ErrDirectorySignatures) {
		t.Fatalf("broken signature counted: %v", err)
	}
	m["sigs"] = append(broken.Sigs, d.Sigs[1])
	if _, err := accept(MustMarshal(m), f.public, f.now, nil); err != nil {
		t.Fatalf("two valid signatures besides a broken one: %v", err)
	}
	// A directory key listed twice by the app is still one key.
	if _, err := accept(signGeneric(t, generic(t, f.directory()), f.keys[0]), []HybridPublicKey{f.public[0], f.public[0]}, f.now, nil); !errors.Is(err, ErrDirectorySignatures) {
		t.Fatalf("one key counted twice: %v", err)
	}
}

// Fields this version does not know are covered by the signatures and
// otherwise ignored.
func TestDirectoryUnknownFields(t *testing.T) {
	f := newDirFixture(t)
	m := generic(t, f.directory())
	m["later"] = map[string]any{"note": "a field of a later version"}
	m["offices"].([]any)[0].(map[any]any)["onion"] = "example.onion"
	m["witnesses"].([]any)[0].(map[any]any)["since"] = uint64(1)
	data := signGeneric(t, m, f.keys[0], f.keys[1])
	d, err := accept(data, f.public, f.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(d.SignedBytes(), []byte("example.onion")) {
		t.Fatal("an unknown field is not signed")
	}
	if len(d.Offices) != 3 || d.Offices[0].Domains[0] != "a.test" {
		t.Fatal("known fields")
	}
	// Changing an unknown field breaks the signatures.
	m["later"] = "another value"
	if _, err := accept(MustMarshal(m), f.public, f.now, nil); !errors.Is(err, ErrDirectorySignatures) {
		t.Fatalf("changed unknown field: %v", err)
	}
	// Adding a signature keeps the unknown fields as they are.
	g := generic(t, f.directory())
	g["later"] = true
	data, err = SignDirectory(signGeneric(t, g, f.keys[0]), f.keys[1])
	if err != nil {
		t.Fatal(err)
	}
	if d, err := accept(data, f.public, f.now, nil); err != nil || !bytes.Contains(d.SignedBytes(), []byte("later")) {
		t.Fatalf("signed with an unknown field: %v", err)
	}
}

func TestDirectoryEncoding(t *testing.T) {
	f := newDirFixture(t)
	data := f.signed(t, f.directory(), 0, 1)
	entries, err := mapEntries(data)
	if err != nil {
		t.Fatal(err)
	}
	// Entries out of order.
	slices.Reverse(entries)
	if _, err := ParseDirectory(appendMap(nil, entries)); !errors.Is(err, ErrDirectoryInvalid) {
		t.Fatalf("keys out of order: %v", err)
	}
	slices.Reverse(entries)
	// An integer not in its shortest form.
	for i, e := range entries {
		if bytes.Equal(e.key, MustMarshal("issued")) {
			v := e.value
			if v[0] != 0x1a { // uint32
				t.Fatalf("issued encoded as %x", v[0])
			}
			long := append([]byte{0x1b, 0, 0, 0, 0}, v[1:]...)
			changed := slices.Clone(entries)
			changed[i] = cborEntry{e.key, long}
			if _, err := ParseDirectory(appendMap(nil, changed)); !errors.Is(err, ErrDirectoryInvalid) {
				t.Fatalf("long integer: %v", err)
			}
		}
	}
	// Trailing bytes, a tag, and a document over the size limit.
	if _, err := ParseDirectory(append(slices.Clone(data), 0)); !errors.Is(err, ErrDirectoryInvalid) {
		t.Fatalf("trailing byte: %v", err)
	}
	if _, err := ParseDirectory(append([]byte{0xd8, 0x18}, data...)); !errors.Is(err, ErrDirectoryInvalid) {
		t.Fatalf("tagged: %v", err)
	}
	m := generic(t, f.directory())
	m["padding"] = make([]byte, MaxDirectorySize)
	if _, err := ParseDirectory(signGeneric(t, m, f.keys[0], f.keys[1])); !errors.Is(err, ErrDirectoryInvalid) {
		t.Fatalf("too large: %v", err)
	}
	m = generic(t, f.directory())
	m["v"] = "0.2"
	if _, err := ParseDirectory(signGeneric(t, m, f.keys[0], f.keys[1])); !errors.Is(err, ErrDirectoryVersion) {
		t.Fatalf("version: %v", err)
	}
	if !bytes.Equal(sigsKey, MustMarshal("sigs")) {
		t.Fatal("sigsKey")
	}
	if _, err := ParseDirectory([]byte{0x80}); !errors.Is(err, ErrDirectoryInvalid) {
		t.Fatalf("not a map: %v", err)
	}
}

func TestDirectoryTime(t *testing.T) {
	f := newDirFixture(t)
	data := f.signed(t, f.directory(), 0, 1)
	d, _ := ParseConfirmedDirectory(answer(data))
	issued, until := time.Unix(int64(d.Issued), 0), time.Unix(int64(d.ValidUntil), 0)
	for _, c := range []struct {
		now  time.Time
		want error
	}{
		{issued.Add(-MaxClockSkew), nil},
		{issued.Add(-MaxClockSkew - time.Second), ErrDirectoryFuture},
		{until.Add(-time.Second), nil},
		{until, ErrDirectoryExpired},
	} {
		if _, err := accept(data, f.public, c.now, nil); !errors.Is(err, c.want) && (err != nil || c.want != nil) {
			t.Errorf("at %v: %v, want %v", c.now.Sub(issued), err, c.want)
		}
	}
	// Never back to an older or the same directory.
	if _, err := accept(data, f.public, f.now, d); !errors.Is(err, ErrDirectoryNotNewer) {
		t.Fatalf("the same directory again: %v", err)
	}
	later := f.directory()
	later.Issued++
	newer, err := accept(f.signed(t, later, 1, 2), f.public, f.now, d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := accept(data, f.public, f.now, newer); !errors.Is(err, ErrDirectoryNotNewer) {
		t.Fatalf("rollback: %v", err)
	}
	too := f.directory()
	too.ValidUntil++
	if _, err := BuildDirectory(too); !errors.Is(err, ErrDirectoryInvalid) {
		t.Fatalf("valid for more than 400 days: %v", err)
	}
}

func TestDirectoryRules(t *testing.T) {
	f := newDirFixture(t)
	for name, change := range map[string]func(*Directory){
		"no confirmers":          func(d *Directory) { d.ConfirmedBy = nil },
		"confirmer no witness":   func(d *Directory) { d.ConfirmedBy = []string{"a.test", "c.test"} },
		"confirmer twice":        func(d *Directory) { d.ConfirmedBy = []string{"a.test", "a.test"} },
		"uppercase confirmer":    func(d *Directory) { d.ConfirmedBy = []string{"A.test"} },
		"no offices":             func(d *Directory) { d.Offices = nil },
		"office without witness": func(d *Directory) { d.Offices[1].Witnesses = nil },
		"witness not listed":     func(d *Directory) { d.Offices[1].Witnesses = []string{"x.test"} },
		"witness twice":          func(d *Directory) { d.Offices[2].Witnesses = []string{"w1.test", "w1.test"} },
		"witness is the office":  func(d *Directory) { d.Offices[0].Witnesses = []string{"a.test"} },
		"witness by other domain": func(d *Directory) {
			d.Witnesses[0].Domain = "a2.test"
			d.Offices[0].Witnesses = []string{"a2.test"}
			d.Offices[1].Witnesses = []string{"a2.test"}
		},
		"witness by key": func(d *Directory) {
			d.Witnesses[2].Key = f.offices["c.test"].Public()
		},
		"witness key of another office": func(d *Directory) {
			d.Witnesses = append(d.Witnesses, DirectoryWitness{Domain: "w4.test", Operator: "Other Mail", Key: f.offices["c.test"].Public()})
		},
		"witness of another operator": func(d *Directory) { d.Witnesses[0].Operator = "Someone Else" },
		"two witnesses, one key":      func(d *Directory) { d.Witnesses[3].Key = d.Witnesses[2].Key },
		"domain twice": func(d *Directory) {
			d.Offices[1].Domains = []string{"b.test", "a2.test"}
			d.Offices[1].AbuseContacts = append(d.Offices[1].AbuseContacts, "abuse@a2.test")
		},
		"uppercase domain":      func(d *Directory) { d.Offices[1].Domains[0] = "B.test" },
		"key of another office": func(d *Directory) { d.Offices[2].DomainKeyFingerprint = d.Offices[0].DomainKeyFingerprint },
		"short fingerprint":     func(d *Directory) { d.Offices[2].DomainKeyFingerprint = d.Offices[2].DomainKeyFingerprint[:31] },
		"country":               func(d *Directory) { d.Offices[0].Country = "sk" },
		"operator":              func(d *Directory) { d.Offices[0].Operator = " Example Mail" },
		"empty operator":        func(d *Directory) { d.Witnesses[4].Operator = "" },
		"http":                  func(d *Directory) { d.Offices[0].PrivacyPolicy = "http://a.test/privacy/" },
		"limits":                func(d *Directory) { d.Offices[0].Limits = "a.test/limits" },
		"abuse of one domain":   func(d *Directory) { d.Offices[0].AbuseContacts = []string{"abuse@a.test"} },
		"abuse not an address":  func(d *Directory) { d.Offices[1].AbuseContacts = append(d.Offices[1].AbuseContacts, "Abuse@B.test") },
		"witness domain":        func(d *Directory) { d.Witnesses[4].Domain = "w3" },
		"witness key":           func(d *Directory) { d.Witnesses[4].Key.MLDSA65 = d.Witnesses[4].Key.MLDSA65[1:] },
		"issued":                func(d *Directory) { d.Issued = 0 },
		"valid_until":           func(d *Directory) { d.ValidUntil = d.Issued },
	} {
		d := f.directory()
		change(&d)
		if _, err := BuildDirectory(d); !errors.Is(err, ErrDirectoryInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The rules hold for a signed directory too.
	d := f.directory()
	d.Offices[0].Witnesses = []string{"a.test"}
	if _, err := accept(signGeneric(t, generic(t, d), f.keys[0], f.keys[1]), f.public, f.now, nil); !errors.Is(err, ErrDirectoryInvalid) {
		t.Fatalf("signed directory with an office that witnesses itself: %v", err)
	}
}

// confirm is a confirmation of a directory by a post office or witness of
// the fixture.
func (f *dirFixture) confirm(t *testing.T, d *Directory, by string, at time.Time) DirectoryConfirmation {
	t.Helper()
	k := f.offices[by]
	if k == nil {
		k = f.wit[by]
	}
	c, err := ConfirmDirectory(d, k, at)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDirectoryConfirmations(t *testing.T) {
	f := newDirFixture(t)
	const day = 24 * time.Hour
	doc := f.signed(t, f.directory(), 0, 1)
	d, err := ParseDirectory(doc)
	if err != nil {
		t.Fatal(err)
	}
	now := f.now.Add(100 * day)
	until := func(cs ...DirectoryConfirmation) time.Duration {
		t.Helper()
		c, err := AcceptDirectory(answer(doc, cs...), f.public, now, nil)
		if err != nil {
			t.Fatal(err)
		}
		at := time.Unix(int64(c.FreshUntil(now)), 0)
		if c.Expired(at.Add(-time.Second)) != at.Add(-time.Second).After(time.Unix(int64(c.FreshUntil(at.Add(-time.Second))), 0)) || c.Expired(now) != !now.Before(at) {
			t.Fatal("Expired does not follow FreshUntil")
		}
		return at.Sub(f.now)
	}
	a := f.confirm(t, d, "a.test", now.Add(-2*day))
	b := f.confirm(t, d, "b.test", now.Add(-5*day))
	w := f.confirm(t, d, "w1.test", now.Add(-9*day))
	for name, c := range map[string]struct {
		cs   []DirectoryConfirmation
		want time.Duration
	}{
		"none":           {nil, 30 * day},
		"one of three":   {[]DirectoryConfirmation{a}, 30 * day},
		"one twice":      {[]DirectoryConfirmation{a, a}, 30 * day},
		"two of three":   {[]DirectoryConfirmation{a, w}, (100 - 9 + 30) * day},
		"all three":      {[]DirectoryConfirmation{w, b, a}, (100 - 5 + 30) * day},
		"future and now": {[]DirectoryConfirmation{a, f.confirm(t, d, "b.test", now.Add(time.Hour)), b}, (100 - 5 + 30) * day},
		"one in future":  {[]DirectoryConfirmation{a, f.confirm(t, d, "b.test", now.Add(MaxClockSkew+time.Second)), w}, (100 - 9 + 30) * day},
	} {
		if got := until(c.cs...); got != c.want {
			t.Errorf("%s: fresh for %v, want %v", name, got, c.want)
		}
	}
	// What is no confirmation of this directory by a confirmer does not count.
	later := b
	later.Time += 60
	another := f.directory()
	another.ValidUntil--
	otherDoc, _ := ParseDirectory(f.signed(t, another, 0, 1))
	for name, c := range map[string]DirectoryConfirmation{
		"time changed":     later,
		"another document": f.confirm(t, otherDoc, "b.test", now),
	} {
		if got := until(a, c); got != 30*day {
			t.Errorf("%s: fresh for %v", name, got)
		}
	}
	// Who is no confirmer confirms nothing, nor does anybody a directory
	// whose validity ended.
	if _, err := ConfirmDirectory(d, f.offices["c.test"], now); !errors.Is(err, ErrDirectoryConfirmer) {
		t.Fatalf("c.test: %v", err)
	}
	if _, err := ConfirmDirectory(d, f.offices["a.test"], f.now.Add(400*day)); !errors.Is(err, ErrDirectoryExpired) {
		t.Fatalf("after its validity: %v", err)
	}
	// One more signature of a directory key leaves confirmations valid.
	more, err := SignDirectory(doc, f.keys[2])
	if err != nil {
		t.Fatal(err)
	}
	if dm, _ := ParseDirectory(more); len(dm.Confirmed(a, b)) != 2 {
		t.Fatal("a third signature took the confirmations away")
	}
	// A clock that was once wrong does not silence a confirmer.
	for _, c := range []struct {
		last time.Time
		due  bool
	}{{time.Unix(0, 0), true}, {now, false}, {now.Add(-7 * day), true}, {now.Add(400 * day), true}, {now.Add(time.Minute), false}} {
		if DueConfirmation(uint64(c.last.Unix()), now) != c.due {
			t.Errorf("confirmed at %v, due at %v: want %v", c.last, now, c.due)
		}
	}
	// An answer built here reads as the same one, whatever the order.
	one, err := d.WithConfirmations(b, a, later, w)
	if err != nil {
		t.Fatal(err)
	}
	two, _ := d.WithConfirmations(w, a, b, a)
	if !bytes.Equal(one.Answer(), two.Answer()) || len(one.Confirmations) != 3 {
		t.Fatal("the answer depends on the order of its confirmations")
	}
	got, err := AcceptDirectory(one.Answer(), f.public, now, nil)
	if err != nil || len(got.Confirmations) != 3 || !bytes.Equal(got.Answer(), one.Answer()) || !bytes.Equal(got.Bytes(), doc) {
		t.Fatalf("round trip: %v", err)
	}
	// The client replaces what it holds only by something newer.
	plain, _ := d.WithConfirmations(a)
	if _, err := AcceptDirectory(one.Answer(), f.public, now, plain); err != nil {
		t.Fatalf("confirmed later: %v", err)
	}
	if _, err := AcceptDirectory(plain.Answer(), f.public, now, one); !errors.Is(err, ErrDirectoryNotNewer) {
		t.Fatalf("confirmed earlier: %v", err)
	}
	if NewerDirectory(one, plain, now) != one || NewerDirectory(plain, one, now) != one || NewerDirectory(nil, one, now) != one || NewerDirectory(one, nil, now) != one {
		t.Fatal("NewerDirectory")
	}
}
