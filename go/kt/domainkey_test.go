package kt

import (
	"errors"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// changeKey gives the log a new domain key, which the old one signed, as a
// post office does: the log goes on, with the heads it still serves signed
// again.
func (l *testLog) changeKey() {
	l.t.Helper()
	next, err := dearpost.NewSigningKey()
	if err != nil {
		l.t.Fatal(err)
	}
	kc, err := dearpost.NewKeyChange(l.key, next.Public())
	if err != nil {
		l.t.Fatal(err)
	}
	l.key, l.desc.KeyChange = next, &kc
	if err := l.desc.Sign(next); err != nil {
		l.t.Fatal(err)
	}
	for i := range l.heads {
		if err := l.heads[i].Sign(next); err != nil {
			l.t.Fatal(err)
		}
	}
}

// look looks an address up in a log, as a client that sends what it knows.
func look(v *Verifier, l *testLog, address string) (*Verified, error) {
	rec, p := l.lookup(address, v.Since(address))
	return v.VerifyLookup(address, rec, p)
}

// A domain key that the old one signed counts at once, and everything the
// client knew of the log still holds: the log goes on (section 5.1).
func TestDomainKeySignedByTheOldOne(t *testing.T) {
	f, anna, v, owner := monitored(t)
	f.log.put(anna.next(t))
	f.tick()
	check := func() []Event {
		t.Helper()
		since := v.MonitorSince(anna.address)
		ev, err := v.VerifyHistory(owner, since, f.log.history(anna.address, since))
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	if ev := check(); len(ev) != 0 {
		t.Fatalf("%+v", ev)
	}
	old := f.log.head()
	before, _ := v.Export()
	f.log.changeKey()
	// The history check may be the first to see the new key.
	m := f.verifier()
	if err := m.Import(before); err != nil {
		t.Fatal(err)
	}
	if ev, err := m.VerifyHistory(owner, 2, f.log.history(anna.address, 2)); err != nil || len(ev) != 0 || m.MonitorSince(anna.address) != 2 {
		t.Fatalf("%v %+v", err, ev)
	}
	// The head the client knows, signed again: the same one.
	res, err := look(v, f.log, anna.address)
	if err != nil || res.Relinked {
		t.Fatalf("%v %+v", err, res)
	}
	if k, ok := v.TrustedKey(f.log.name); !ok || !k.Equal(f.log.key.Public()) {
		t.Fatal("the client trusts another key")
	}
	if since := v.MonitorSince(anna.address); since != 2 {
		t.Fatalf("asks since %d", since)
	}
	f.log.put(anna.next(t))
	f.tick()
	if ev := check(); len(ev) != 0 {
		t.Fatalf("%+v", ev)
	}
	// What the old key signs says nothing any more.
	if _, err := v.CheckSeen(old.Seen()); !errors.Is(err, ErrIgnored) {
		t.Fatalf("a head signed by the old key: %v", err)
	}

	// The new key does not let the log go back: neither behind a version
	// nor to another head of an epoch the client has seen.
	w := f.verifier()
	if err := w.Import(before); err != nil {
		t.Fatal(err)
	}
	fork := newTestLog(t, f.log.name, f.key, &f.now)
	fork.put(f.log.recs[anna.address][0].rec)
	fork.close()
	for fork.open() < f.log.open() {
		fork.close()
	}
	fork.changeKey()
	var alarm *AlarmError
	if _, err := look(w, fork, anna.address); err == nil || errors.As(err, &alarm) {
		t.Fatalf("a log that went back with its new key: %v", err)
	}
	// Nor to another version of the same number.
	if err := w.Import(before); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(time.Hour)
	other := newTestLog(t, f.log.name, f.key, &f.now)
	other.put(f.log.recs[anna.address][0].rec)
	other.close()
	for other.open() < f.log.open() {
		other.close()
	}
	other.put(f.log.recs[anna.address][1].rec) // the same record, in another epoch: another history
	other.close()
	other.changeKey()
	if _, err := look(w, other, anna.address); err == nil || errors.As(err, &alarm) {
		t.Fatalf("a log that shows another history with its new key: %v", err)
	}
}

// A domain key that nothing vouches for is taken once the domain has shown
// it for 72 hours. What the client knew of the log then counts as of an
// older generation, whatever the number of the new one.
func TestDomainKeyThatNothingVouchesFor(t *testing.T) {
	f, anna, v, owner := monitored(t)
	boris := newPerson(t, "boris@"+f.log.name, f.now)
	b1, b2 := boris.next(t), boris.next(t)
	f.log.put(b1)
	f.log.put(b2)
	f.tick()
	f.tick()
	if _, err := look(v, f.log, boris.address); err != nil {
		t.Fatal(err)
	}
	old := f.log
	// The post office lost its key and its log, and starts again from a
	// backup that holds an older record of boris.
	key, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	a1 := old.recs[anna.address][0].rec
	f.log = newTestLogGen(t, old.name, key, &f.now, 0, []dearpost.AddressRecord{a1, b1})
	f.now = f.now.Add(10 * time.Minute)
	for h := 0; h < 72; h += 6 {
		if _, err := look(v, f.log, boris.address); !errors.Is(err, ErrKeyWaits) {
			t.Fatalf("after %d hours: %v", h, err)
		}
		v.CheckFailed(anna.address)
		// The state survives a restart of the app.
		data, err := v.Export()
		if err != nil {
			t.Fatal(err)
		}
		v = f.verifier()
		if err := v.Import(data); err != nil {
			t.Fatal(err)
		}
		for range 6 {
			f.tick()
		}
	}
	res, err := look(v, f.log, boris.address)
	if err != nil || !res.Relinked || res.Version != 1 {
		t.Fatalf("after 72 hours: %v %+v", err, res)
	}
	v.CheckFailed(anna.address)
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("the checks that failed while the key waited accuse the post office: %v", err)
	}
	since := v.MonitorSince(anna.address)
	if since != 0 {
		t.Fatalf("asks since %d", since)
	}
	ev, err := v.VerifyHistory(owner, since, f.log.history(anna.address, since))
	if err != nil || !hasEvent(ev, EventGenerationGap) || len(alarmsOf(ev)) != 0 {
		t.Fatalf("%v %+v", err, ev)
	}
	// The old key is now the one nothing vouches for.
	if err := old.desc.Sign(old.key); err != nil {
		t.Fatal(err)
	}
	for old.open() < f.log.open()+80 {
		old.close()
	}
	if _, err := look(v, old, boris.address); !errors.Is(err, ErrKeyWaits) {
		t.Fatalf("the old key again: %v", err)
	}
}

// A device that checks nothing but its own history sees the new key only
// there. The check in which the key begins to count ends the run of checks
// that failed while it waited, whatever becomes of the history in it
// (section 5.1): neither it nor a failed request after it accuses the post
// office.
func TestNewDomainKeyCountsInHistoryCheck(t *testing.T) {
	f, anna, v, owner := monitored(t)
	key, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	a1 := f.log.recs[anna.address][0].rec
	f.log = newTestLogGen(t, f.log.name, key, &f.now, 0, []dearpost.AddressRecord{a1})
	f.now = f.now.Add(10 * time.Minute)
	check := func() error {
		since := v.MonitorSince(anna.address)
		_, err := v.VerifyHistory(owner, since, f.log.history(anna.address, since))
		return err
	}
	for h := 0; h < 72; h += 6 {
		if err := check(); !errors.Is(err, ErrKeyWaits) {
			t.Fatalf("after %d hours: %v", h, err)
		}
		for range 6 {
			f.tick()
		}
	}
	// The device asked since a version of the old log, so the history must
	// be asked for again, but the lookup in the answer verified.
	if err := check(); !errors.Is(err, ErrHistoryRestart) {
		t.Fatalf("after 72 hours: %v", err)
	}
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("the checks that failed while the key waited accuse the post office: %v", err)
	}
	f.now = f.now.Add(time.Minute)
	v.CheckFailed(anna.address)
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("one failed request later: %v", err)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
}

// The directory's word for a new key counts at once, and a key it does not
// list is never taken by waiting.
func TestDomainKeyOfTheDirectory(t *testing.T) {
	f, anna, v, _ := monitored(t)
	listed := f.key.Public().Fingerprint()
	v.Policy = func(string) Policy { return Policy{DomainKeyFingerprint: listed} }
	if _, err := look(v, f.log, anna.address); err != nil {
		t.Fatal(err)
	}
	key, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	f.log = newTestLogGen(t, f.log.name, key, &f.now, 3, []dearpost.AddressRecord{f.log.recs[anna.address][0].rec})
	for range 10 {
		for range 12 {
			f.tick()
		}
		if _, err := look(v, f.log, anna.address); !errors.Is(err, ErrPinMismatch) {
			t.Fatalf("a key the directory does not list: %v", err)
		}
	}
	listed = key.Public().Fingerprint()
	if _, err := look(v, f.log, anna.address); err != nil {
		t.Fatal(err)
	}
	// The listed key vouches for the next one before the directory does.
	f.log.changeKey()
	if _, err := look(v, f.log, anna.address); err != nil {
		t.Fatal(err)
	}
}

// A post office that names its log after another post office changes nothing
// about what a client knows of that one, whichever it meets first (section
// 16.2).
func TestLogNameOfAnotherPostOffice(t *testing.T) {
	for _, first := range []bool{true, false} {
		f, anna, v, owner := monitored(t)
		if first {
			v = f.verifier()
		}
		eve := newPerson(t, "eve@evil.test", f.now)
		key, err := dearpost.NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		evil := newTestLogGen(t, f.log.name, key, &f.now, 7, []dearpost.AddressRecord{eve.next(t)})
		evil.desc.Domain = "evil.test"
		if err := evil.desc.Sign(key); err != nil {
			t.Fatal(err)
		}
		f.now = f.now.Add(time.Hour)
		f.log.close()
		evil.close()
		lookups := func() {
			t.Helper()
			if _, err := look(v, evil, eve.address); err != nil {
				t.Fatal(err)
			}
			if _, err := look(v, f.log, anna.address); err != nil {
				t.Fatalf("met first: %v: %v", first, err)
			}
		}
		lookups()
		since := v.MonitorSince(anna.address)
		if _, err := v.VerifyHistory(owner, since, f.log.history(anna.address, since)); err != nil {
			t.Fatal(err)
		}
		lookups()
		// Letters carry the head of the log's own post office, and both
		// heads are checked with their own key.
		if h := v.SeenHeads(f.log.name); len(h) != 1 || h[0].Verify(f.key.Public()) != nil {
			t.Fatalf("seen heads %+v", h)
		}
		ours, theirs := f.log.head(), evil.head()
		for _, h := range []dearpost.SeenHead{ours.Seen(), theirs.Seen()} {
			if need, err := v.CheckSeen(h); err != nil || need != nil {
				t.Fatalf("%+v %v", need, err)
			}
		}
	}
}
