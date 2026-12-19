package dearpost

import (
	"bytes"
	"testing"
	"time"
)

// rebindSetup returns Bob's current record (two devices) and a record that
// rebinds the address to a new identity with one new device.
func rebindSetup(t *testing.T, now time.Time) (pair, *Device, AddressRecord) {
	t.Helper()
	p := setup(t)
	newPhone, err := NewDevice("bob@b.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	activeFrom := uint64(now.Add(RebindHold).Unix())
	if err := newPhone.SetActiveFrom(activeFrom); err != nil {
		t.Fatal(err)
	}
	rec, err := NewRebindRecord(RebindTicket{Record: p.bobRecord, ActiveFrom: activeFrom}, newPhone.Identity, []DeviceCertificate{newPhone.Cert})
	if err != nil {
		t.Fatal(err)
	}
	return p, newPhone, rec
}

func TestRebindRecordHold(t *testing.T) {
	now := time.Now()
	p, newPhone, rec := rebindSetup(t, now)

	// Round trip keeps the signature valid.
	var back AddressRecord
	if err := Unmarshal(MustMarshal(rec), &back); err != nil {
		t.Fatal(err)
	}
	if err := back.Verify(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(MustMarshal(back), MustMarshal(rec)) {
		t.Fatal("re-encoding changed the bytes")
	}

	// During the hold the old devices receive letters, the new one does not.
	active := rec.ActiveDevices(now)
	if len(active) != 2 || !bytes.Equal(active[0].DeviceID, p.bob.ID) {
		t.Fatalf("during the hold: %d active devices", len(active))
	}
	if _, ok := rec.DeviceAt(p.bobMac.ID, now); !ok {
		t.Fatal("old device cannot act during the hold")
	}
	if _, ok := rec.DeviceAt(newPhone.ID, now); !ok {
		t.Fatal("new device cannot act during the hold (it uploads prekeys)")
	}
	// A letter sealed now opens on the old devices only.
	env, err := Seal(SealOptions{
		Letter:     Letter{Type: LetterTypeLetter, From: "alice@a.test", To: "bob@b.test", Body: "still you?"},
		SenderCert: p.alice.Cert, SenderKey: p.alice.Key, Recipient: rec, Prekeys: p.bobPrekeys, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.bob.Open(env); err != nil {
		t.Fatal(err)
	}
	if _, err := newPhone.Open(env); err == nil {
		t.Fatal("new identity opened a letter sealed during the hold")
	}

	// After the hold the new device receives letters and the old ones are out.
	later := now.Add(RebindHold + time.Second)
	active = rec.ActiveDevices(later)
	if len(active) != 1 || !bytes.Equal(active[0].DeviceID, newPhone.ID) {
		t.Fatalf("after the hold: %+v", active)
	}
	if _, ok := rec.DeviceAt(p.bob.ID, later); ok {
		t.Fatal("old device still acts after the hold")
	}
}

func TestRebindRecordRules(t *testing.T) {
	now := time.Now()
	p, newPhone, good := rebindSetup(t, now)
	resign := func(r AddressRecord, k *SigningKey) AddressRecord {
		if err := r.Sign(k); err != nil {
			t.Fatal(err)
		}
		return r
	}
	cases := map[string]func() AddressRecord{
		"version gap": func() AddressRecord {
			r := good
			r.Version++
			return resign(r, newPhone.Identity)
		},
		"same identity": func() AddressRecord {
			r := good
			r.Devices = []DeviceCertificate{p.bob.Cert}
			return resign(r, p.bob.Identity)
		},
		"new device active early": func() AddressRecord {
			c := newPhone.Cert
			c.ActiveFrom = uint64(now.Unix())
			if err := c.Sign(newPhone.Identity); err != nil {
				t.Fatal(err)
			}
			r := good
			r.Devices = []DeviceCertificate{c}
			return resign(r, newPhone.Identity)
		},
		"forged nested rebind": func() AddressRecord {
			r := good
			inner := *good.Rebind
			inner.Previous.Rebind = &Rebind{ActiveFrom: 1, Previous: p.bobRecord}
			r.Rebind = &inner
			return resign(r, newPhone.Identity)
		},
		"previous rebind still on hold": func() AddressRecord {
			// A second rebind requested while the first one waits.
			third, err := NewDevice("bob@b.test", nil, now)
			if err != nil {
				t.Fatal(err)
			}
			c := third.Cert
			c.ActiveFrom = good.Rebind.ActiveFrom + 3600
			if err := c.Sign(third.Identity); err != nil {
				t.Fatal(err)
			}
			r := AddressRecord{Address: good.Address, Version: good.Version + 1, Devices: []DeviceCertificate{c},
				Rebind: &Rebind{ActiveFrom: good.Rebind.ActiveFrom + 3600, Previous: good}}
			return resign(r, third.Identity)
		},
		"active_from missing": func() AddressRecord {
			r := good
			inner := *good.Rebind
			inner.ActiveFrom = 0
			r.Rebind = &inner
			return resign(r, newPhone.Identity)
		},
		"forged previous": func() AddressRecord {
			r := good
			inner := *good.Rebind
			inner.Previous.Revoked = [][]byte{p.bobMac.ID} // no longer what the old identity signed
			r.Rebind = &inner
			return resign(r, newPhone.Identity)
		},
	}
	for name, mk := range cases {
		if err := mk().Verify(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// After a completed rebind the new identity may lose everything again
// before it has uploaded a clean record: a second rebind embeds the first.
func TestRebindAfterCompletedRebind(t *testing.T) {
	now := time.Now()
	_, newPhone, first := rebindSetup(t, now)
	later := now.Add(RebindHold + time.Hour)
	third, err := NewDevice("bob@b.test", nil, later)
	if err != nil {
		t.Fatal(err)
	}
	activeFrom := uint64(later.Add(RebindHold).Unix())
	if err := third.SetActiveFrom(activeFrom); err != nil {
		t.Fatal(err)
	}
	second, err := NewRebindRecord(RebindTicket{Record: first, ActiveFrom: activeFrom}, third.Identity, []DeviceCertificate{third.Cert})
	if err != nil {
		t.Fatal(err)
	}
	if active := second.ActiveDevices(later); len(active) != 1 || !bytes.Equal(active[0].DeviceID, newPhone.ID) {
		t.Fatalf("during the second hold the first new device receives letters, got %+v", active)
	}
	if !second.OnHold(third.ID, later) || second.OnHold(newPhone.ID, later) {
		t.Fatal("OnHold marks the wrong device")
	}
	// A third rebind without a clean record in between is refused.
	evenLater := later.Add(RebindHold + time.Hour)
	fourth, _ := NewDevice("bob@b.test", nil, evenLater)
	af := uint64(evenLater.Add(RebindHold).Unix())
	if err := fourth.SetActiveFrom(af); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRebindRecord(RebindTicket{Record: second, ActiveFrom: af}, fourth.Identity, []DeviceCertificate{fourth.Cert}); err == nil {
		t.Fatal("rebind depth is not bounded")
	}
	// With a clean record of the second identity it works again.
	clean, err := NewRecord(third.Identity, "bob@b.test", second.Version+1, []DeviceCertificate{third.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRebindRecord(RebindTicket{Record: clean, ActiveFrom: af}, fourth.Identity, []DeviceCertificate{fourth.Cert}); err != nil {
		t.Fatal(err)
	}
}

func TestCancelRebindRecord(t *testing.T) {
	now := time.Now()
	p, newPhone, rec := rebindSetup(t, now)
	if _, err := CancelRebindRecord(rec, newPhone.Identity); err == nil {
		t.Fatal("the new identity cancelled the rebind")
	}
	c, err := CancelRebindRecord(rec, p.bob.Identity)
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != rec.Version+1 || c.Rebind != nil || !c.IdentityKey.Equal(p.bob.Identity.Public()) || len(c.Devices) != 2 {
		t.Fatalf("cancel record %+v", c)
	}
	if err := c.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestBindingCoversRequest(t *testing.T) {
	p := setup(t)
	q := RegisterRequest{Record: p.bobRecord, Prekeys: p.bobPrekeys, Challenge: []byte("challenge")}
	h := q.Binding()
	q.Attestation = Attestation{Kind: AttestAppAttest, Token: []byte("x")}
	if !bytes.Equal(h, q.Binding()) {
		t.Fatal("binding depends on the attestation")
	}
	q.Challenge = []byte("challengf")
	if bytes.Equal(h, q.Binding()) {
		t.Fatal("binding ignores the challenge")
	}
	q.Challenge = []byte("challenge")
	q.Grant = []byte{1}
	if bytes.Equal(h, q.Binding()) {
		t.Fatal("binding ignores the grant")
	}
	r := RebindRequest{Address: "bob@b.test", IdentityKey: p.alice.Identity.Public(), Challenge: []byte("c")}
	rh := r.Binding()
	r.IdentityKey = p.bob.Identity.Public()
	if bytes.Equal(rh, r.Binding()) {
		t.Fatal("rebind binding ignores the identity key")
	}
}

func TestNameSkeleton(t *testing.T) {
	same := [][]string{
		{"anna.k", "anna_k", "anna-k", "annak"},
		{"bob0", "bobo", "b.o.b.o"},
		{"m1ke", "mlke"},
		{"corner", "comer"},
		{"rrn", "rm"},
	}
	for _, group := range same {
		for _, n := range group[1:] {
			if NameSkeleton(n) != NameSkeleton(group[0]) {
				t.Errorf("%q and %q should share a skeleton: %q vs %q", group[0], n, NameSkeleton(group[0]), NameSkeleton(n))
			}
		}
	}
	for _, pair := range [][2]string{{"ali", "all"}, {"anna", "anne"}, {"bob", "bobby"}} {
		if NameSkeleton(pair[0]) == NameSkeleton(pair[1]) {
			t.Errorf("%q and %q must stay different", pair[0], pair[1])
		}
	}
	if bytes.Equal(SkeletonHash("anna.k@a.test"), SkeletonHash("annak@b.test")) {
		t.Error("skeletons of different domains collide")
	}
	if !bytes.Equal(SkeletonHash("anna.k@a.test"), SkeletonHash("annak@a.test")) {
		t.Error("skeleton hash ignores the skeleton")
	}
}

func TestDomainOwnerTXT(t *testing.T) {
	fp := bytes.Repeat([]byte{7}, 32)
	tok := []byte("0123456789abcdef")
	s := DomainOwnerTXT(fp, tok)
	gotFP, gotTok, err := ParseDomainOwnerTXT(s)
	if err != nil || !bytes.Equal(gotFP, fp) || !bytes.Equal(gotTok, tok) {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range []string{"", "v=spf1 -all", "v=dearpost1; office=AA; token=AA", "v=dearpost1; token=AA", "v=dearpost1;office"} {
		if _, _, err := ParseDomainOwnerTXT(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func FuzzParseDomainOwnerTXT(f *testing.F) {
	f.Add(DomainOwnerTXT(bytes.Repeat([]byte{1}, 32), []byte("token")))
	f.Add("v=dearpost1; office=; token=")
	f.Fuzz(func(t *testing.T, s string) {
		fp, tok, err := ParseDomainOwnerTXT(s)
		if err == nil && (len(fp) != 32 || len(tok) == 0) {
			t.Fatalf("accepted malformed record %q", s)
		}
	})
}

// TestAdoptCert: a device takes a certificate the post office holds for
// it with another active_from, and no other.
func TestAdoptCert(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d, err := NewDevice("vera.lind@mail.example", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	held := d.Cert
	if err := d.SetActiveFrom(uint64(now.Add(20 * time.Minute).Unix())); err != nil {
		t.Fatal(err)
	}
	other, _ := NewDevice("vera.lind@mail.example", d.Identity, now)
	stranger, _ := NewDevice("vera.lind@mail.example", nil, now)
	tampered := held
	tampered.ActiveFrom++
	for name, c := range map[string]DeviceCertificate{"another device": other.Cert, "another identity": stranger.Cert, "tampered": tampered} {
		if err := d.AdoptCert(c); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if err := d.AdoptCert(held); err != nil || d.Cert.ActiveFrom != held.ActiveFrom {
		t.Fatalf("its own: %v", err)
	}
}
