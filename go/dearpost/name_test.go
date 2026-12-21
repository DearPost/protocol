package dearpost

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCleanWriterName(t *testing.T) {
	long := strings.Repeat("я", MaxWriterName)
	cases := []struct {
		why, in, want string
		ok            bool
	}{
		{"Latin", "Anna Petrova", "Anna Petrova", true},
		{"Cyrillic", "Аня Петрова", "Аня Петрова", true},
		{"Chinese", "張偉", "張偉", true},
		{"right to left", "مريم", "مريم", true},
		{"empty", "", "", true},
		{"only white space", " \t\u3000\u00a0 ", "", true},
		{"trimmed at both ends", "\u2003 Anna Petrova\n", "Anna Petrova", true},
		{"white space inside stays", "Anna  Petrova", "Anna  Petrova", true},
		{"NFC", "Zoe\u0301", "Zoé", true},
		{"NFC of a Hangul syllable", "\u1112\u1161\u11ab", "한", true},
		{"64 scalars", long, long, true},
		{"64 scalars after trimming", "  " + long + "  ", long, true},
		{"64 scalars after NFC", strings.Repeat("e\u0301", MaxWriterName), strings.Repeat("é", MaxWriterName), true},
		{"65 scalars", long + "я", long + "я", false},
		{"zero width non-joiner in Persian", "می\u200cخواهم", "می\u200cخواهم", true},
		{"zero width joiner in Devanagari", "क्\u200dष", "क्\u200dष", true},
		{"emoji with zero width joiners", "Anna 👩\u200d👩\u200d👧", "Anna 👩\u200d👩\u200d👧", true},
		{"tab inside", "Anna\tPetrova", "Anna\tPetrova", false},
		{"line feed inside", "Anna\nPetrova", "Anna\nPetrova", false},
		{"NUL", "Anna\x00", "Anna\x00", false},
		{"C1 control", "Anna\u0085Petrova", "Anna\u0085Petrova", false},
		{"line separator", "Anna\u2028Petrova", "Anna\u2028Petrova", false},
		{"paragraph separator", "Anna\u2029Petrova", "Anna\u2029Petrova", false},
		{"right-to-left override", "Anna\u202eavortep", "Anna\u202eavortep", false},
		{"left-to-right embedding", "\u202aAnna", "\u202aAnna", false},
		{"pop directional formatting", "Anna\u202c", "Anna\u202c", false},
		{"first strong isolate", "\u2068Anna\u2069", "\u2068Anna\u2069", false},
		{"right-to-left mark", "Anna\u200f", "Anna\u200f", false},
		{"left-to-right mark", "\u200eمريم", "\u200eمريم", false},
		{"Arabic letter mark", "مريم\u061c", "مريم\u061c", false},
	}
	for _, c := range cases {
		got, ok := CleanWriterName(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: CleanWriterName(%q) = %q, %v; want %q, %v", c.why, c.in, got, ok, c.want, c.ok)
		}
		if ok && got != "" && !ValidWriterName(got) {
			t.Errorf("%s: the clean name %q is not valid", c.why, got)
		}
		if !ok && ValidWriterName(got) {
			t.Errorf("%s: %q is valid, but cleaning it failed", c.why, got)
		}
	}
	if _, ok := CleanWriterName("Anna\xff"); ok {
		t.Error("invalid UTF-8 cleaned")
	}
}

func TestValidWriterName(t *testing.T) {
	for _, name := range []string{"Anna Petrova", "Аня Петрова", "張偉", "Zoé", strings.Repeat("я", MaxWriterName), "می\u200cخواهم", "👩\u200d👩\u200d👧", "\u0301"} {
		if !ValidWriterName(name) {
			t.Errorf("%q is not valid", name)
		}
	}
	for why, name := range map[string]string{
		"empty":                 "",
		"65 scalars":            strings.Repeat("я", MaxWriterName+1),
		"not NFC":               "Zoe\u0301",
		"white space at start":  " Anna",
		"white space at end":    "Anna\u00a0",
		"ideographic space":     "張偉\u3000",
		"control":               "Anna\x07",
		"bidi isolate":          "\u2067Anna",
		"bidi override":         "\u202dAnna",
		"invalid UTF-8":         "Anna\xc3",
		"line separator inside": "A\u2028B",
	} {
		if ValidWriterName(name) {
			t.Errorf("%s: %q is valid", why, name)
		}
	}
}

func TestWriterName(t *testing.T) {
	l := Letter{Type: LetterTypeLetter, Name: "Аня Петрова"}
	if l.WriterName() != "Аня Петрова" {
		t.Fatalf("name %q", l.WriterName())
	}
	for _, bad := range []Letter{
		{Type: LetterTypeLetter, Name: "Anna\u202e"},
		{Type: LetterTypeLetter, Name: " Anna"},
		{Type: LetterTypeLetter, Name: strings.Repeat("a", MaxWriterName+1)},
		{Type: LetterTypeMove, Name: "Anna"},
		{Type: LetterTypeDeviceSetup, Name: "Anna"},
		{Type: "later-type", Name: "Anna"},
	} {
		if got := bad.WriterName(); got != "" {
			t.Errorf("%+v: name %q", bad, got)
		}
	}
}

// sealUnchecked seals a letter as Seal does, without the checks of
// section 7.1 that Seal makes for the writer: what a client that breaks
// them could send.
func sealUnchecked(t *testing.T, l Letter, cert DeviceCertificate, key *SigningKey, rec AddressRecord, prekeys []Prekey, now time.Time) Envelope {
	t.Helper()
	l.V = Version
	id := RandomBytes(EnvelopeIDSize)
	signed := SignedLetter{Letter: l, SenderCert: cert, EnvelopeID: id, SeenHeads: []SeenHead{}}
	sig, err := signObject(key, TypeSignedLetter, signed.unsigned())
	if err != nil {
		t.Fatal(err)
	}
	signed.Sig = sig
	plaintext, err := Marshal(signedLetterFields(signed))
	if err != nil {
		t.Fatal(err)
	}
	env, err := sealContent(EnvelopeKindLetter, plaintext, id, rec, prekeys, now)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestSealOpenWithName(t *testing.T) {
	p := setup(t)
	now := time.Now()
	letter := Letter{Type: LetterTypeLetter, From: "alice@a.test", Name: "Аня Петрова", To: "bob@b.test", Written: 1, Body: "Hello, Bob", Photos: []Photo{}}
	env, err := Seal(SealOptions{Letter: letter, SenderCert: p.alice.Cert, SenderKey: p.alice.Key, Recipient: p.bobRecord, Prekeys: p.bobPrekeys, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.bob.Open(env)
	if err != nil {
		t.Fatal(err)
	}
	if got.Letter.Name != "Аня Петрова" || got.Letter.WriterName() != "Аня Петрова" || got.Letter.Body != "Hello, Bob" {
		t.Fatalf("letter %+v", got.Letter)
	}
	// The name is inside the ciphertext only.
	if b := MustMarshal(env); strings.Contains(string(b), "Аня") || strings.Contains(string(b), "name") {
		t.Fatal("the name shows outside the ciphertext")
	}
	// A letter without a name has no "name" field at all.
	plain := letter
	plain.Name = ""
	if strings.Contains(string(MustMarshal(plain)), "name") {
		t.Fatal("an empty name is encoded")
	}

	// The writer seals only a valid name, and only in a letter.
	for why, l := range map[string]Letter{
		"not trimmed":          {Type: LetterTypeLetter, From: "alice@a.test", Name: "Anna ", To: "bob@b.test", Photos: []Photo{}},
		"too long":             {Type: LetterTypeLetter, From: "alice@a.test", Name: strings.Repeat("a", MaxWriterName+1), To: "bob@b.test", Photos: []Photo{}},
		"bidi control":         {Type: LetterTypeLetter, From: "alice@a.test", Name: "Anna\u202e", To: "bob@b.test", Photos: []Photo{}},
		"in a move notice":     {Type: LetterTypeMove, From: "alice@a.test", Name: "Anna", To: "bob@b.test", MovedFrom: "alice@old.test", Photos: []Photo{}},
		"in a device setup":    {Type: LetterTypeDeviceSetup, From: "alice@a.test", Name: "Anna", To: "bob@b.test", RecoveryRoot: make([]byte, 32), Photos: []Photo{}},
		"in a type of its own": {Type: "later-type", From: "alice@a.test", Name: "Anna", To: "bob@b.test", Photos: []Photo{}},
	} {
		if _, err := Seal(SealOptions{Letter: l, SenderCert: p.alice.Cert, SenderKey: p.alice.Key, Recipient: p.bobRecord, Prekeys: p.bobLastResort, Now: now}); err == nil {
			t.Errorf("%s: sealed", why)
		}
	}
	if _, err := Seal(SealOptions{Letter: Letter{Type: LetterTypeLetter, From: "alice@a.test", Name: "Anna\x00", To: "bob@b.test"}, SenderCert: p.alice.Cert, SenderKey: p.alice.Key, Recipient: p.bobRecord, Prekeys: p.bobLastResort, Now: now}); !errors.Is(err, ErrInvalidWriterName) {
		t.Errorf("a control character: %v", err)
	}
}

// A reader keeps a letter whose name breaks the rules and shows it without
// the name; it discards a move notice or a device setup that carries one.
func TestOpenWithBadName(t *testing.T) {
	p := setup(t)
	now := time.Now()
	open := func(l Letter) (SignedLetter, error) {
		env := sealUnchecked(t, l, p.alice.Cert, p.alice.Key, p.bobRecord, p.bobLastResort, now)
		return p.bob.Open(env)
	}
	for _, name := range []string{"Anna\u202eavortep", strings.Repeat("я", MaxWriterName+1), " Anna", "Zoe\u0301", "Anna\nPetrova"} {
		got, err := open(Letter{Type: LetterTypeLetter, From: "alice@a.test", Name: name, To: "bob@b.test", Body: "Hello", Photos: []Photo{}})
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if got.Letter.WriterName() != "" || got.Letter.Body != "Hello" {
			t.Fatalf("%q: shown as %q", name, got.Letter.WriterName())
		}
		// The letter is kept as signed, the name included.
		if got.Letter.Name != name || got.Bytes() == nil {
			t.Fatalf("%q: not kept as received", name)
		}
	}
	if _, err := open(Letter{Type: LetterTypeMove, From: "alice@a.test", Name: "Anna", To: "bob@b.test", MovedFrom: "alice@old.test", Photos: []Photo{}}); err == nil {
		t.Error("opened a move notice with a name")
	}
	if _, err := open(Letter{Type: LetterTypeDeviceSetup, From: "alice@a.test", Name: "Anna", To: "bob@b.test", RecoveryRoot: make([]byte, 32), Photos: []Photo{}}); err == nil {
		t.Error("opened a device setup with a name")
	}
}
