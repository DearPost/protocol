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
// one operator and witness each other; c.test has three witnesses of two
// other operators.
func (f *dirFixture) directory() Directory {
	office := func(domains []string, operator string, witnesses []string, independent bool) DirectoryOffice {
		o := DirectoryOffice{Domains: domains, DomainKeyFingerprint: f.offices[domains[0]].Public().Fingerprint(), Country: "SK", Operator: operator,
			PrivacyPolicy: "https://" + domains[0] + "/privacy/", Limits: "https://" + domains[0] + "/limits/", Witnesses: witnesses, IndependentWitnesses: independent}
		for _, d := range domains {
			o.AbuseContacts = append(o.AbuseContacts, "abuse@"+d)
		}
		return o
	}
	return Directory{
		V: Version, Issued: uint64(f.now.Unix()), ValidUntil: uint64(f.now.Add(MaxDirectoryValidity).Unix()),
		Offices: []DirectoryOffice{
			office([]string{"a.test", "a2.test"}, "Example Mail", []string{"b.test"}, false),
			office([]string{"b.test"}, "Example Mail", []string{"a.test"}, false),
			office([]string{"c.test"}, "Other Mail", []string{"w1.test", "w2.test", "w3.test"}, true),
		},
		Witnesses: []DirectoryWitness{
			{Domain: "a.test", Operator: "Example Mail", Key: f.offices["a.test"].Public()},
			{Domain: "b.test", Operator: "Example Mail", Key: f.offices["b.test"].Public()},
			{Domain: "w1.test", Operator: "Witness One", Key: f.wit["w1.test"].Public()},
			{Domain: "w2.test", Operator: "Witness Two", Key: f.wit["w2.test"].Public()},
			{Domain: "w3.test", Operator: "Witness One", Key: f.wit["w3.test"].Public()},
		},
	}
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
	d, err := AcceptDirectory(data, f.public, f.now, nil)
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
		if _, err := AcceptDirectory(data, f.public, f.now, nil); !errors.Is(err, ErrDirectorySignatures) {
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
	if _, err := AcceptDirectory(MustMarshal(m), f.public, f.now, nil); !errors.Is(err, ErrDirectorySignatures) {
		t.Fatalf("broken signature counted: %v", err)
	}
	m["sigs"] = append(broken.Sigs, d.Sigs[1])
	if _, err := AcceptDirectory(MustMarshal(m), f.public, f.now, nil); err != nil {
		t.Fatalf("two valid signatures besides a broken one: %v", err)
	}
	// A directory key listed twice by the app is still one key.
	if _, err := AcceptDirectory(signGeneric(t, generic(t, f.directory()), f.keys[0]), []HybridPublicKey{f.public[0], f.public[0]}, f.now, nil); !errors.Is(err, ErrDirectorySignatures) {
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
	d, err := AcceptDirectory(data, f.public, f.now, nil)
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
	if _, err := AcceptDirectory(MustMarshal(m), f.public, f.now, nil); !errors.Is(err, ErrDirectorySignatures) {
		t.Fatalf("changed unknown field: %v", err)
	}
	// Adding a signature keeps the unknown fields as they are.
	g := generic(t, f.directory())
	g["later"] = true
	data, err = SignDirectory(signGeneric(t, g, f.keys[0]), f.keys[1])
	if err != nil {
		t.Fatal(err)
	}
	if d, err := AcceptDirectory(data, f.public, f.now, nil); err != nil || !bytes.Contains(d.SignedBytes(), []byte("later")) {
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
	d, _ := ParseDirectory(data)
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
		if _, err := AcceptDirectory(data, f.public, c.now, nil); !errors.Is(err, c.want) && (err != nil || c.want != nil) {
			t.Errorf("at %v: %v, want %v", c.now.Sub(issued), err, c.want)
		}
	}
	if !d.Expired(until) || d.Expired(until.Add(-time.Second)) {
		t.Fatal("Expired")
	}
	// Never back to an older or the same directory.
	if _, err := AcceptDirectory(data, f.public, f.now, d); !errors.Is(err, ErrDirectoryNotNewer) {
		t.Fatalf("the same directory again: %v", err)
	}
	later := f.directory()
	later.Issued++
	newer, err := AcceptDirectory(f.signed(t, later, 1, 2), f.public, f.now, d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptDirectory(data, f.public, f.now, newer); !errors.Is(err, ErrDirectoryNotNewer) {
		t.Fatalf("rollback: %v", err)
	}
	too := f.directory()
	too.ValidUntil++
	if _, err := BuildDirectory(too); !errors.Is(err, ErrDirectoryInvalid) {
		t.Fatalf("valid for more than 30 days: %v", err)
	}
}

func TestDirectoryRules(t *testing.T) {
	f := newDirFixture(t)
	for name, change := range map[string]func(*Directory){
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
	if _, err := AcceptDirectory(signGeneric(t, generic(t, d), f.keys[0], f.keys[1]), f.public, f.now, nil); !errors.Is(err, ErrDirectoryInvalid) {
		t.Fatalf("signed directory with an office that witnesses itself: %v", err)
	}
}

func TestDirectoryIndependent(t *testing.T) {
	f := newDirFixture(t)
	data := f.signed(t, f.directory(), 0, 1)
	d, _ := ParseDirectory(data)
	a, _ := d.Office("a.test")
	c, _ := d.Office("c.test")
	if d.WitnessesIndependent(a) || d.Independent(a) {
		t.Fatal("a witness of the same operator is not independent")
	}
	if !d.WitnessesIndependent(c) || !d.Independent(c) {
		t.Fatal("three witnesses of two other operators")
	}
	c.IndependentWitnesses = false
	if d.Independent(c) {
		t.Fatal("shown independent though the maintainers do not say so")
	}

	// Witnesses by operator, for an office run by "Own".
	w := &Directory{}
	for _, n := range []struct{ domain, operator string }{
		{"o1.test", "Own"}, {"o2.test", "Own"}, {"o3.test", "Own"}, {"o4.test", "Own"},
		{"x1.test", "X"}, {"x2.test", "X"}, {"y1.test", "Y"},
	} {
		w.Witnesses = append(w.Witnesses, DirectoryWitness{Domain: n.domain, Operator: n.operator})
	}
	for _, c := range []struct {
		witnesses []string
		want      bool
	}{
		{[]string{"x1.test", "x2.test", "y1.test"}, true},
		{[]string{"x1.test", "y1.test"}, false},
		{[]string{"x1.test", "x2.test"}, false},
		{[]string{"x1.test", "x2.test", "y1.test", "o1.test", "o2.test", "o3.test"}, true},
		{[]string{"x1.test", "x2.test", "y1.test", "o1.test", "o2.test", "o3.test", "o4.test"}, false},
		{[]string{"x1.test", "x2.test", "y1.test", "z1.test"}, false},
	} {
		o := DirectoryOffice{Operator: "Own", Witnesses: c.witnesses, IndependentWitnesses: true}
		if got := w.Independent(o); got != c.want {
			t.Errorf("%v: %v", c.witnesses, got)
		}
	}
}
