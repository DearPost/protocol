package dearpost

import (
	"testing"
	"time"
)

func TestKeyChange(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	key := func() *SigningKey {
		k, err := NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	old, next, other := key(), key(), key()
	kc, err := NewKeyChange(old, next.Public())
	if err != nil {
		t.Fatal(err)
	}
	d := OfficeDescriptor{V: Version, Domain: "a.test", API: "https://a.test", KeyChange: &kc, ValidUntil: uint64(now.Add(time.Hour).Unix())}
	if err := d.Sign(next); err != nil {
		t.Fatal(err)
	}
	var got OfficeDescriptor
	if err := Unmarshal(MustMarshal(d), &got); err != nil {
		t.Fatal(err)
	}
	if err := got.Verify(now); err != nil {
		t.Fatal(err)
	}
	if !got.Follows(old.Public().Fingerprint()) || got.Follows(next.Public().Fingerprint()) || got.Follows(other.Public().Fingerprint()) {
		t.Fatal("the change is not from the old key")
	}
	// The statement names the new key: it does not lead to another one.
	got.DomainKey = other.Public()
	if got.Follows(old.Public().Fingerprint()) {
		t.Fatal("a change to one key taken for a change to another")
	}
	// The field is covered by the descriptor's signature.
	got = d
	got.KeyChange = nil
	if got.Verify(now) == nil {
		t.Fatal("a descriptor verifies without its key change")
	}
	// Nobody else signs for the old key.
	forged, err := NewKeyChange(other, next.Public())
	if err != nil {
		t.Fatal(err)
	}
	forged.Previous = old.Public()
	d.KeyChange = &forged
	if d.Follows(old.Public().Fingerprint()) {
		t.Fatal("a change that the old key did not sign")
	}
}

func TestWaitingKey(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	k1, k2 := []byte("key 1"), []byte("key 2")
	type look struct {
		hours float64
		key   []byte
		taken bool
	}
	for name, looks := range map[string][]look{
		"72 hours":         {{0, k1, false}, {30, k1, false}, {71.9, k1, false}, {72, k1, true}},
		"another key":      {{0, k1, false}, {40, k2, false}, {72, k2, false}, {80, k1, false}, {120, k1, false}, {152, k1, true}},
		"a gap":            {{0, k1, false}, {48, k1, false}, {97, k1, false}, {140, k1, false}, {169, k1, true}},
		"seen once":        {{0, k1, false}, {100, k1, false}},
		"clock going back": {{0, k1, false}, {40, k1, false}, {-10, k1, false}, {30, k1, false}, {62, k1, true}},
	} {
		var w WaitingKey
		for i, l := range looks {
			if got := w.Look(l.key, start.Add(time.Duration(l.hours*float64(time.Hour)))); got != l.taken {
				t.Errorf("%s: look %d: taken %v", name, i, got)
			}
		}
	}
}
