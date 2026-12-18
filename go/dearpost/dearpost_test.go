package dearpost

import (
	"bytes"
	"testing"
	"time"
)

func TestNormalizeAddress(t *testing.T) {
	good := map[string]string{
		"Anna@WriteMe.Here": "anna@writeme.here",
		"a.b-c_d@x.org":     "a.b-c_d@x.org",
		"abc@fruity.email":  "abc@fruity.email",
	}
	for in, want := range good {
		got, err := NormalizeAddress(in)
		if err != nil || got != want {
			t.Errorf("NormalizeAddress(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{"ab@x.org", ".abc@x.org", "abc.@x.org", "a..b@x.org", "аnna@x.org", "abc@localhost", "abc", "abcdefghijklmnopqrstuvwxyz0123456@x.org"}
	for _, in := range bad {
		if _, err := NormalizeAddress(in); err == nil {
			t.Errorf("NormalizeAddress(%q) accepted", in)
		}
	}
}

func TestHybridSignature(t *testing.T) {
	k, err := NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := SigningKeyFromSeed(k.Seed())
	if !k.Public().Equal(k2.Public()) {
		t.Fatal("seed does not reproduce the key")
	}
	sig, err := k.SignRaw([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Public().VerifyRaw([]byte("hello"), sig); err != nil {
		t.Fatal(err)
	}
	if err := k.Public().VerifyRaw([]byte("hellO"), sig); err == nil {
		t.Fatal("tampered message accepted")
	}
	broken := sig
	broken.MLDSA65 = append([]byte(nil), sig.MLDSA65...)
	broken.MLDSA65[10] ^= 1
	if err := k.Public().VerifyRaw([]byte("hello"), broken); err == nil {
		t.Fatal("signature with a broken ML-DSA part accepted")
	}
}

type pair struct {
	alice, bob, bobMac *Device
	bobRecord          AddressRecord
	bobPrekeys         []Prekey // one one-time prekey per device
	bobLastResort      []Prekey // the last-resort prekey of each device
}

func setup(t *testing.T) pair {
	t.Helper()
	now := time.Now()
	alice, err := NewDevice("alice@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	bob, _ := NewDevice("bob@b.test", nil, now)
	bobMac, _ := NewDevice("bob@b.test", bob.Identity, now)
	rec, err := NewRecord(bob.Identity, "bob@b.test", 1, []DeviceCertificate{bob.Cert, bobMac.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p1, _ := bob.MakePrekeys(2, true, now)
	p2, _ := bobMac.MakePrekeys(2, true, now)
	return pair{alice, bob, bobMac, rec, []Prekey{p1[0], p2[0]}, []Prekey{p1[2], p2[2]}}
}

func TestSealOpen(t *testing.T) {
	p := setup(t)
	env, err := Seal(SealOptions{
		Letter:     Letter{Type: LetterTypeLetter, From: "alice@a.test", To: "bob@b.test", Written: 1, Body: "Hello, Bob"},
		SenderCert: p.alice.Cert,
		SenderKey:  p.alice.Key,
		Recipient:  p.bobRecord,
		Prekeys:    p.bobPrekeys,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(env.Keys) != 2 {
		t.Fatalf("want 2 sealed keys, got %d", len(env.Keys))
	}
	for _, dev := range []*Device{p.bob, p.bobMac} {
		got, err := dev.Open(env)
		if err != nil {
			t.Fatal(err)
		}
		if got.Letter.Body != "Hello, Bob" || got.Letter.From != "alice@a.test" {
			t.Fatalf("unexpected letter %+v", got.Letter)
		}
		if !got.SenderCert.IdentityKey.Equal(p.alice.Identity.Public()) {
			t.Fatal("sender identity mismatch")
		}
	}
	// Forward secrecy: the one-time prekey is gone, so the envelope cannot be opened again.
	if _, err := p.bob.Open(env); err == nil {
		t.Fatal("envelope opened twice")
	}
}

func TestTamperedEnvelope(t *testing.T) {
	p := setup(t)
	env, err := Seal(SealOptions{
		Letter:     Letter{Type: LetterTypeLetter, From: "alice@a.test", To: "bob@b.test", Body: "x"},
		SenderCert: p.alice.Cert, SenderKey: p.alice.Key, Recipient: p.bobRecord, Prekeys: p.bobPrekeys,
	})
	if err != nil {
		t.Fatal(err)
	}
	env.Ciphertext[len(env.Ciphertext)-1] ^= 1
	if _, err := p.bob.Open(env); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestRecordRejectsForeignDevice(t *testing.T) {
	p := setup(t)
	mallory, _ := NewDevice("bob@b.test", nil, time.Now()) // different identity
	rec, _ := NewRecord(p.bob.Identity, "bob@b.test", 2, []DeviceCertificate{p.bob.Cert, mallory.Cert}, nil)
	if err := rec.Verify(); err == nil {
		t.Fatal("record with a device of another identity accepted")
	}
}

func TestDeterministicEncoding(t *testing.T) {
	p := setup(t)
	a := MustMarshal(p.bobRecord)
	var back AddressRecord
	if err := Unmarshal(a, &back); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, MustMarshal(back)) {
		t.Fatal("re-encoding changed the bytes")
	}
	if err := back.Verify(); err != nil {
		t.Fatal(err)
	}
}

// TestSameUnsigned: a record signed again, with other signatures, says the
// same thing; one with another device, another active_from or another
// identity key does not.
func TestSameUnsigned(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a, _ := NewDevice("anna@a.test", nil, now)
	rec := func(d *Device) AddressRecord {
		r, err := NewRecord(a.Identity, "anna@a.test", 1, []DeviceCertificate{d.Cert}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	first, again := rec(a), rec(a)
	if bytes.Equal(MustMarshal(first), MustMarshal(again)) {
		t.Fatal("signing again gave the same bytes")
	}
	if !first.SameUnsigned(again) {
		t.Fatal("a record signed again is not the same")
	}
	other, _ := NewDevice("anna@a.test", a.Identity, now)
	later, _ := NewDevice("anna@a.test", a.Identity, now)
	later.Cert = a.Cert // the same device, made active later
	if err := later.SetActiveFrom(uint64(now.Unix()) + 60); err != nil {
		t.Fatal(err)
	}
	stranger, _ := NewDevice("anna@a.test", nil, now)
	strangers, _ := NewRecord(stranger.Identity, "anna@a.test", 1, []DeviceCertificate{a.Cert}, nil)
	for name, r := range map[string]AddressRecord{"another device": rec(other), "another active_from": rec(later), "another identity": strangers} {
		if first.SameUnsigned(r) {
			t.Errorf("%s: the same", name)
		}
	}
}
