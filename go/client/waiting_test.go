package client

import (
	"errors"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// TestOpenLetterFromWaitingDevice: the recipient discards a letter that
// left a device of its sender before the device was active, as one sent
// through a post office that does not refuse such a device would (section
// 7.3), and opens the same letter when it arrived once the device was
// active.
func TestOpenLetterFromWaitingDevice(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	sender, err := dearpost.NewDevice("anna@a.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	waits := now.Add(24*time.Hour + time.Minute)
	if err := sender.SetActiveFrom(uint64(waits.Unix())); err != nil {
		t.Fatal(err)
	}
	bob, err := dearpost.NewDevice("bob@b.test", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := dearpost.NewRecord(bob.Identity, bob.Address, 1, []dearpost.DeviceCertificate{bob.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	seal := func() *dearpost.Envelope {
		keys, err := bob.MakePrekeys(1, false, now)
		if err != nil {
			t.Fatal(err)
		}
		env, err := dearpost.Seal(dearpost.SealOptions{
			Letter:     dearpost.Letter{Type: dearpost.LetterTypeLetter, From: "anna@a.test", To: "bob@b.test", Written: uint64(now.Unix()) / 60 * 60, Body: "It is me, Anna"},
			SenderCert: sender.Cert, SenderKey: sender.Key, Recipient: rec, Prekeys: keys, Now: now,
		})
		if err != nil {
			t.Fatal(err)
		}
		return &env
	}
	c := New("https://b.test", bob)
	for _, x := range []struct {
		name     string
		accepted time.Time
		received time.Time
		ok       bool
	}{
		{"accepted at once", now, now, false},
		{"accepted at once, opened a day later", now, waits.Add(time.Hour), false},
		{"no time from the office, received at once", time.Time{}, now, false},
		{"accepted when the device was active", waits, waits, true},
		{"no time from the office, received later", time.Time{}, waits, true},
	} {
		c.Now = func() time.Time { return x.received }
		item := dearpost.InboxItem{Kind: dearpost.ItemEnvelope, Envelope: seal()}
		if !x.accepted.IsZero() {
			item.Accepted = uint64(x.accepted.Unix())
		}
		sl, _, err := c.OpenLetter(item, nil)
		switch {
		case x.ok && err != nil:
			t.Errorf("%s: %v", x.name, err)
		case x.ok && sl.Letter.Body != "It is me, Anna":
			t.Errorf("%s: %+v", x.name, sl.Letter)
		case !x.ok && !errors.Is(err, dearpost.ErrSentBeforeActive):
			t.Errorf("%s: %v", x.name, err)
		}
	}
}

// RunWaiting takes a new certificate while other letters are sealed: they
// carry the one from before or the one after it, never a mix of both, which
// no recipient would accept. For the race detector.
func TestCertificateChangesWhileLettersAreSealed(t *testing.T) {
	c := newTestClient(t, "https://a.test")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range uint64(20) {
			if err := c.Device.SetActiveFrom(i); err != nil {
				t.Error(err)
			}
		}
	}()
	for range 20 {
		c.certActive()
		if err := c.Device.Certificate().Verify(); err != nil {
			t.Error(err)
		}
	}
	<-done
}
