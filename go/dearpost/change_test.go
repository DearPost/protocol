package dearpost

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func changeFixture(t *testing.T, now time.Time) (*Device, AddressRecord) {
	t.Helper()
	d, err := NewDevice("anna@old.test", nil, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := NewRecord(d.Identity, d.Address, 1, []DeviceCertificate{d.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return d, rec
}

func TestDeviceKeepsOpeningLettersToTheAddressLeft(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	anna, rec := changeFixture(t, now)
	ben, err := NewDevice("ben@other.test", nil, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := anna.MakePrekeys(3, false, now)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(to AddressRecord, key Prekey) Envelope {
		env, err := Seal(SealOptions{
			Letter:     Letter{Type: LetterTypeLetter, From: ben.Address, To: to.Address, Written: uint64(now.Unix()), Body: "Hello"},
			SenderCert: ben.Cert, SenderKey: ben.Key, Recipient: to, Prekeys: []Prekey{key}, Now: now,
		})
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	before := seal(rec, keys[0])
	moved, err := ChangeRecord(anna.Identity, rec, "anna@new.test", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := anna.ChangeAddress(moved); err != nil {
		t.Fatal(err)
	}
	if anna.Address != "anna@new.test" || anna.Cert.Address != "anna@new.test" || len(anna.Left) != 1 || anna.Left[0] != "anna@old.test" {
		t.Fatalf("address %s, left %v", anna.Address, anna.Left)
	}
	if err := anna.ChangeAddress(moved); err != nil || len(anna.Left) != 1 {
		t.Fatalf("the same change again: %v, left %v", err, anna.Left)
	}
	if l, err := anna.Open(before); err != nil || l.Letter.To != "anna@old.test" {
		t.Fatalf("a letter sealed before the change: %v", err)
	}
	if _, err := anna.Open(seal(moved, keys[1])); err != nil {
		t.Fatalf("a letter to the new address: %v", err)
	}
	strange, _ := NewRecord(anna.Identity, "anna@elsewhere.test", 1, nil, nil)
	cert := anna.Cert
	cert.Address = strange.Address
	if err := cert.Sign(anna.Identity); err != nil {
		t.Fatal(err)
	}
	strange.Devices = []DeviceCertificate{cert}
	if err := strange.Sign(anna.Identity); err != nil {
		t.Fatal(err)
	}
	if _, err := anna.Open(seal(strange, keys[2])); err == nil {
		t.Fatal("opened a letter to an address that was never the person's")
	}

	// Back to the first address: it is no longer among those left.
	back, err := ChangeRecord(anna.Identity, moved, "anna@old.test", 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := anna.ChangeAddress(back); err != nil || anna.Address != "anna@old.test" || len(anna.Left) != 1 || anna.Left[0] != "anna@new.test" {
		t.Fatalf("back: %v, address %s, left %v", err, anna.Address, anna.Left)
	}
}

func TestChangeAddressRefusesAnotherPersonsRecord(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	anna, rec := changeFixture(t, now)
	other, _ := changeFixture(t, now)
	cert := anna.Cert
	cert.Address = "anna@new.test"
	if err := cert.Sign(other.Identity); err != nil {
		t.Fatal(err)
	}
	forged, err := NewRecord(other.Identity, "anna@new.test", 1, []DeviceCertificate{cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := anna.ChangeAddress(forged); !errors.Is(err, ErrMovedKeyChanged) {
		t.Fatalf("took a record of another identity: %v", err)
	}
	without, err := NewRecord(anna.Identity, "anna@new.test", 1, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := anna.ChangeAddress(without); !errors.Is(err, ErrNoDevice) {
		t.Fatalf("took a record without this device: %v", err)
	}
	if anna.Address != rec.Address || len(anna.Left) != 0 {
		t.Fatalf("address %s, left %v", anna.Address, anna.Left)
	}
	if _, err := ChangeRecord(other.Identity, rec, "anna@new.test", 1); err == nil {
		t.Fatal("made a record with another identity key")
	}
}

func TestSealRefusesABrokenMoveNotice(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	anna, rec := changeFixture(t, now)
	ben, err := NewDevice("ben@new.test", nil, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := anna.MakePrekeys(1, false, now)
	if err != nil {
		t.Fatal(err)
	}
	letter := NewMoveNotice(ben.Address, "ben@old.test", anna.Address, now)
	opt := SealOptions{Letter: letter, SenderCert: ben.Cert, SenderKey: ben.Key, Recipient: rec, Prekeys: keys, Now: now}
	env, err := Seal(opt)
	if err != nil {
		t.Fatal(err)
	}
	got, err := anna.Open(env)
	if err != nil || got.Letter.Type != LetterTypeMove || got.Letter.MovedFrom != "ben@old.test" || got.Letter.Body != "" {
		t.Fatalf("notice: %v %+v", err, got.Letter)
	}
	opt.Letter.Body = "and a word"
	if _, err := Seal(opt); err == nil {
		t.Fatal("sealed a move notice with a body")
	}
}

func TestAddressNoticeSizeHint(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	anna, rec := changeFixture(t, now)
	m, err := NewMovePointer(anna.Identity, rec.Address, "anna@new.test", now)
	if err != nil {
		t.Fatal(err)
	}
	id := bytes.Repeat([]byte{1}, EnvelopeIDSize)
	for _, n := range []AddressNotice{{ID: id, Changed: &LookupResponse{Record: rec}}, {ID: id, Away: &m}, {ID: id, DeletesAt: 1 << 40}, {ID: id, Kept: true}} {
		it := InboxItem{Kind: ItemAddress, Address: &n}
		if !bytes.Equal(it.ID(), id) || it.Listed() {
			t.Errorf("id %x", it.ID())
		}
		if hint, size := it.SizeHint(), EncodedSize(it); hint < size {
			t.Errorf("hint %d for %d bytes", hint, size)
		}
	}
}
