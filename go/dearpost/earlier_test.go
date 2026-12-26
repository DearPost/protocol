package dearpost

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

// TestEarlierVectors checks testvectors/earlier-v0.1.json (sections 7.1.3
// and 7.3).
func TestEarlierVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testvectors/earlier-v0.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Description string
		Now         int64
		Letter      struct {
			From, To         string
			Written          uint64
			Body             string
			Earlier          []string
			CBOR             string `json:"cbor"`
			SignedLetter     string `json:"signed_letter"`
			Signed, Envelope string
		}
		Reader []struct {
			Why, Letter string
			Names       []string
		}
		Discarded []struct{ Why, Letter string }
		Seen      []struct {
			Why   string
			Steps []struct {
				From, Sender string
				EnvelopeID   string `json:"envelope_id"`
				Earlier      []string
				OwnDevice    bool `json:"own_device"`
				Result       string
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	ids := func(in []string) EarlierEnvelopes {
		var out EarlierEnvelopes
		for _, s := range in {
			out = append(out, unhex(s))
		}
		return out
	}

	lv := v.Letter
	built := Letter{V: Version, Type: LetterTypeLetter, From: lv.From, To: lv.To, Written: lv.Written, Body: lv.Body, Photos: []Photo{}, Earlier: ids(lv.Earlier)}
	if !bytes.Equal(MustMarshal(built), unhex(lv.CBOR)) || len(built.Earlier) != 2 {
		t.Fatal("the letter does not encode to its bytes")
	}
	get := loadBaseVectors(t)
	var env Envelope
	if err := Unmarshal(unhex(lv.Envelope), &env); err != nil {
		t.Fatal(err)
	}
	opened, err := Open(env, "bob@b.test", get("bob", "device_id"), func(id uint64) ([]byte, bool) { return get("bob", "prekey_seed"), id == 7 })
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened.Signed.Bytes(), unhex(lv.SignedLetter)) || !bytes.Equal(MustMarshal(opened.Signed.Letter), unhex(lv.CBOR)) {
		t.Fatal("the envelope does not hold the signed letter")
	}
	if signed, err := SignedBytesOf(TypeSignedLetter, opened.Signed); err != nil || !bytes.Equal(signed, unhex(lv.Signed)) {
		t.Fatalf("signed bytes: %v", err)
	}

	if len(v.Reader) < 14 || len(v.Discarded) < 5 || len(v.Seen) < 12 {
		t.Fatalf("only %d reader, %d discarded and %d seen cases", len(v.Reader), len(v.Discarded), len(v.Seen))
	}
	same := func(a, b EarlierEnvelopes) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if !bytes.Equal(a[i], b[i]) {
				return false
			}
		}
		return true
	}
	for _, c := range v.Reader {
		var l Letter
		if err := Unmarshal(unhex(c.Letter), &l); err != nil {
			t.Fatalf("reader %s: %v", c.Why, err)
		}
		if !same(l.Earlier, ids(c.Names)) || l.Earlier == nil {
			t.Errorf("reader %s: names %x", c.Why, l.Earlier)
		}
		if err := l.checkEarlier(false); err != nil {
			t.Errorf("reader %s: the letter is discarded: %v", c.Why, err)
		}
		if err := l.checkEarlier(true); (err == nil) != (len(c.Names) > 0) {
			t.Errorf("reader %s: a writer sends it: %v", c.Why, err)
		}
	}
	for _, x := range v.Discarded {
		var l Letter
		if err := Unmarshal(unhex(x.Letter), &l); err != nil {
			t.Fatal(err)
		}
		if l.checkMove() == nil && l.checkEarlier(false) == nil {
			t.Errorf("letter not discarded: %s", x.Why)
		}
		l.Earlier = nil
		if l.checkMove() != nil || l.checkEarlier(false) != nil {
			t.Errorf("%s: discarded without the field too", x.Why)
		}
	}
	keys := map[string]HybridPublicKey{}
	for _, c := range v.Seen {
		var s SeenEnvelopes
		for i, step := range c.Steps {
			key, ok := keys[step.Sender]
			if !ok {
				sk, err := NewSigningKey()
				if err != nil {
					t.Fatal(err)
				}
				key = sk.Public()
				keys[step.Sender] = key
			}
			if step.OwnDevice {
				s.Have(key, unhex(step.EnvelopeID))
				continue
			}
			got := s.Take(SignedLetter{Letter: Letter{Type: LetterTypeLetter, Earlier: ids(step.Earlier)}, SenderCert: DeviceCertificate{IdentityKey: key}, EnvelopeID: unhex(step.EnvelopeID)})
			if want := map[string]Taken{"new": TakenNew, "repeat": TakenRepeat, "copy": TakenCopy}[step.Result]; got != want || step.Result == "" {
				t.Errorf("seen %s, step %d: %v, want %s", c.Why, i, got, step.Result)
			}
		}
	}
}

// A writer seals only ids that break no rule, and only in a letter. A reader
// keeps a letter whose list breaks one, as signed, and discards a move
// notice or device setup that carries the field, whatever its value.
func TestSealOpenWithEarlier(t *testing.T) {
	p := setup(t)
	now := time.Now()
	many := func(n int) EarlierEnvelopes {
		out := EarlierEnvelopes{}
		for range n {
			out = append(out, RandomBytes(EnvelopeIDSize))
		}
		return out
	}
	letter := func(e EarlierEnvelopes) Letter {
		// Written long ago: no reader minds.
		return Letter{Type: LetterTypeLetter, From: "alice@a.test", To: "bob@b.test", Written: uint64(now.Add(-90 * 24 * time.Hour).Unix()), Body: "Dear Bob", Photos: []Photo{}, Earlier: e}
	}
	seal := func(l Letter) (Envelope, error) {
		return Seal(SealOptions{Letter: l, SenderCert: p.alice.Cert, SenderKey: p.alice.Key, Recipient: p.bobRecord, Prekeys: p.bobPrekeys, Now: now})
	}
	want := many(MaxEarlier)
	env, err := seal(letter(want))
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.bob.Open(env)
	if err != nil || len(got.Letter.Earlier) != MaxEarlier || !bytes.Equal(got.Letter.Earlier[7], want[7]) {
		t.Fatalf("%v %x", err, got.Letter.Earlier)
	}
	short := many(2)
	short[1] = short[1][:15]
	for why, e := range map[string]EarlierEnvelopes{"an empty list": {}, "nine ids": many(MaxEarlier + 1), "a short id": short} {
		if _, err := seal(letter(e)); !errors.Is(err, ErrInvalidEarlier) {
			t.Errorf("%s: %v", why, err)
		}
	}
	id := many(1)
	for why, l := range map[string]Letter{
		"a move notice":     {Type: LetterTypeMove, From: "alice@a.test", To: "bob@b.test", MovedFrom: "alice@old.test", Photos: []Photo{}, Earlier: id},
		"a device setup":    {Type: LetterTypeDeviceSetup, From: "alice@a.test", To: "bob@b.test", RecoveryRoot: make([]byte, 32), Photos: []Photo{}, Earlier: id},
		"a type of its own": {Type: "later-type", From: "alice@a.test", To: "bob@b.test", Photos: []Photo{}, Earlier: id},
		"an emptied setup":  {Type: LetterTypeDeviceSetup, From: "alice@a.test", To: "bob@b.test", RecoveryRoot: make([]byte, 32), Photos: []Photo{}, Earlier: EarlierEnvelopes{}},
		"an emptied notice": {Type: LetterTypeMove, From: "alice@a.test", To: "bob@b.test", MovedFrom: "alice@old.test", Photos: []Photo{}, Earlier: EarlierEnvelopes{}},
	} {
		if _, err := seal(l); err == nil {
			t.Errorf("%s: sealed", why)
		}
	}

	raw := func(typ string, earlier any) map[string]any {
		m := rawLetter(typ, "Hello", nil)
		delete(m, "format")
		m["earlier"] = earlier
		return m
	}
	for _, bad := range []any{"text", nil, []any{}, []any{[]byte{1}}, uint64(7)} {
		// A prekey opens one letter: each case has a party of its own.
		p := setup(t)
		env, plaintext := sealRaw(t, raw(LetterTypeLetter, bad), p, time.Now())
		opened, err := p.bob.Open(env)
		if err != nil || len(opened.Letter.Earlier) != 0 || opened.Letter.Body != "Hello" || !bytes.Equal(opened.Bytes(), plaintext) {
			t.Errorf("earlier %#v: %v", bad, err)
		}
	}
	for _, typ := range []string{LetterTypeMove, LetterTypeDeviceSetup} {
		for _, e := range []any{nil, []any{}, []any{[]byte(id[0])}} {
			p := setup(t)
			env, _ := sealRaw(t, raw(typ, e), p, time.Now())
			if _, err := p.bob.Open(env); err == nil {
				t.Errorf("opened a %s with earlier %#v", typ, e)
			}
		}
	}
}

// Whoever names somebody else's envelopes, seen or still to come, reaches
// only letters of their own, and a letter that failed a check leaves no
// trace that costs the good one.
func TestEarlierIsOfItsSigner(t *testing.T) {
	newKey := func() HybridPublicKey {
		sk, err := NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		return sk.Public()
	}
	alice, mallory := newKey(), newKey()
	letter := func(key HybridPublicKey, id []byte, earlier ...[]byte) SignedLetter {
		return SignedLetter{Letter: Letter{Type: LetterTypeLetter, Earlier: earlier}, SenderCert: DeviceCertificate{IdentityKey: key}, EnvelopeID: id}
	}
	first, second := RandomBytes(16), RandomBytes(16)
	var s SeenEnvelopes
	// Mallory learned both ids, say as the operator of a post office.
	if got := s.Take(letter(mallory, RandomBytes(16), first, second)); got != TakenNew {
		t.Fatalf("Mallory's own letter: %v", got)
	}
	if got := s.Take(letter(alice, first)); got != TakenNew {
		t.Fatalf("Alice's letter after Mallory named it: %v", got)
	}
	if got := s.Take(letter(mallory, RandomBytes(16), first)); got == TakenCopy {
		t.Fatal("Mallory's letter counts as a copy of Alice's")
	}
	if got := s.Take(letter(alice, second, first)); got != TakenCopy {
		t.Fatalf("Alice's own copy: %v", got)
	}
}
