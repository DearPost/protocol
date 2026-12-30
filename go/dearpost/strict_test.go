package dearpost

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"
)

// The rules for addresses are ASCII only (section 4.1): a letter or a space
// of another script that lowercasing or trimming would turn into a plain
// one is refused, not read as another person's address.
func TestAddressRulesAreASCII(t *testing.T) {
	for in, want := range map[string]string{
		"Anna@Example.ORG":         "anna@example.org",
		" \tanna@example.org\r\n":  "anna@example.org",
		"\u212Aate@example.org":    "", // KELVIN SIGN, whose lower case is k
		"anna@example.org\u00A0":   "", // NO-BREAK SPACE
		"\u2003anna@example.org":   "", // EM SPACE
		"anna@192.168.0.1":         "",
		"anna@example.123":         "",
		"anna@1.example":           "anna@1.example",
		"anna@example.xn--p1ai":    "anna@example.xn--p1ai",
		"anna@163.com":             "anna@163.com",
		"anna@example.\u212Aitty":  "",
		"anna@example.org.":        "",
		"anna@\u0130stanbul.test":  "", // LATIN CAPITAL LETTER I WITH DOT ABOVE
		"\u0130nna@istanbul.test":  "",
		"anna@example.org\u200E":   "",
		"anna@xn--e1afmkfd.\u0440": "",
	} {
		got, err := NormalizeAddress(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for in, want := range map[string]string{
		"Example.ORG.":      "example.org",
		" example.org\n":    "example.org",
		"\u212Aitty.test":   "",
		"example.org\u00A0": "",
		"10.0.0.1":          "",
	} {
		got, err := NormalizeDomain(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("domain %q: %q, %v", in, got, err)
		}
	}
}

// A post office reads an envelope as a stream and refuses what the device
// of its recipient would refuse (section 7.4): it would keep a letter for 7
// days that nobody can open, and tell the sender nothing.
func TestStreamedEnvelopeNeedsTheNormalAddress(t *testing.T) {
	env := testEnvelope(1, 100)
	env.To = "Boris@b.test"
	if env.CheckShape() == nil {
		t.Fatal("the device takes it")
	}
	data := MustMarshal(env)
	info, err := ReadEnvelope(bytes.NewReader(data), int64(len(data)), io.Discard, nil)
	if err == nil {
		err = info.CheckShape()
	}
	if err == nil {
		t.Fatal("the post office takes an address with capitals")
	}
}

// The claim of a post office that forwards role mail carries no acceptances
// (section 10.3).
func TestOldEmailClaimHasNoAcceptances(t *testing.T) {
	a := Acceptance{V: Version, Office: "b.test", From: "boris@b.test", To: "anna@a.test", Expires: 86400, Tag: RandomBytes(16)}
	for _, r := range []ClaimRequest{{OldEmail: true}, {Acceptances: []Acceptance{a}}} {
		if err := r.CheckShape(); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	if (ClaimRequest{OldEmail: true, Acceptances: []Acceptance{a}}).CheckShape() == nil {
		t.Error("old email with an acceptance is taken")
	}
}

// A signed prekey still has to be one of section 6.3.
func TestPrekeyFields(t *testing.T) {
	dev, err := NewDevice("anna@a.test", nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	good := Prekey{DeviceID: RandomBytes(DeviceIDSize), PrekeyID: 7, Kind: PrekeyOneTime, Public: make([]byte, KEMPublicKeySize)}
	last := good
	last.Kind, last.Expires = PrekeyLastResort, 1<<40
	for name, c := range map[string]struct {
		from   Prekey
		change func(*Prekey)
		ok     bool
	}{
		"one-time":                       {good, func(*Prekey) {}, true},
		"last-resort":                    {last, func(*Prekey) {}, true},
		"largest id":                     {good, func(p *Prekey) { p.PrekeyID = MaxPrekeyID }, true},
		"id over 2^53-1":                 {good, func(p *Prekey) { p.PrekeyID = MaxPrekeyID + 1 }, false},
		"short device id":                {good, func(p *Prekey) { p.DeviceID = p.DeviceID[:8] }, false},
		"one-time that expires":          {good, func(p *Prekey) { p.Expires = 1 }, false},
		"last-resort that never expires": {last, func(p *Prekey) { p.Expires = 0 }, false},
	} {
		p := c.from
		c.change(&p)
		if err := p.Sign(dev.Key); err != nil {
			t.Fatal(err)
		}
		if err := p.Verify(dev.Key.Public()); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A meta holds only the types of section 3.2, in unknown fields too.
func TestMetaHoldsOnlyTheTypesOfTheProtocol(t *testing.T) {
	for name, value := range map[string][]byte{
		"float":             {0xf9, 0x3c, 0x00},
		"tag":               {0xc1, 0x01},
		"undefined":         {0xf7},
		"simple value":      {0xe0},
		"text not in UTF-8": {0x61, 0xff},
	} {
		b := append([]byte{0xa1, 0x64, 'l', 'a', 't', 'e'}, value...)
		if _, err := (Delivery{Meta: b}).DecodeMeta(); !errors.Is(err, errMeta) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := (Delivery{Meta: []byte{0xa1, 0x64, 'l', 'a', 't', 'e', 0x01}}).DecodeMeta(); err != nil {
		t.Errorf("an unknown field: %v", err)
	}
}
