package kt

import (
	"errors"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// failFor records a failed check of an own address now and then every
// hour for d, closing an epoch of the log each hour: a device whose checks
// keep failing while its log publishes.
func failFor(f *fixture, v *Verifier, address string, d time.Duration) {
	v.CheckFailed(address)
	for i := 0; i < int(d/time.Hour); i++ {
		f.tick()
		v.CheckFailed(address)
	}
}

// alarmsVerify fails the test if an alarm comes without evidence that
// verifies under the log's key: an alarm may only ever carry evidence.
func alarmsVerify(t *testing.T, ev []Event, key dearpost.HybridPublicKey) {
	t.Helper()
	for _, e := range ev {
		if !e.Alarm() {
			continue
		}
		if e.Evidence == nil {
			t.Fatalf("alarm %s without evidence", e.Kind)
		}
		if err := VerifyEvidence(*e.Evidence, key); err != nil {
			t.Fatalf("alarm %s with evidence that does not verify: %v", e.Kind, err)
		}
	}
}

// A rejected history keeps nothing of the versions folded before the
// rejection: the office can make up a version that is not in its tree,
// signed by another identity, with a device the owner never had. Neither
// that answer nor an honest one later raises an alarm for that device,
// whose evidence could not verify (section 16.8).
func TestRejectedHistoryDropsFoldedDevices(t *testing.T) {
	f, anna, v, owner := monitored(t)
	f.log.put(anna.next(t)) // version 2
	f.tick()
	f.log.put(anna.next(t)) // version 3
	f.tick()
	evil := newPerson(t, anna.address, f.now)
	evil.version = 1
	forged := f.log.history(anna.address, 1)
	forged.Versions[0].Record = evil.next(t) // a version 2 the log never had
	ev, err := v.VerifyHistory(owner, 1, forged)
	if err == nil {
		t.Fatalf("forged history accepted: %+v", ev)
	}
	alarmsVerify(t, ev, f.key.Public())
	if hasEvent(ev, EventDeviceUnconfirmed) {
		t.Fatalf("device of a rejected version reported: %+v", ev)
	}
	for i := 0; i < int(DeviceGrace/time.Hour)+1; i++ {
		f.tick()
	}
	ev, err = v.VerifyHistory(owner, 1, f.log.history(anna.address, 1))
	if err != nil {
		t.Fatal(err)
	}
	alarmsVerify(t, ev, f.key.Public())
	if len(alarmsOf(ev)) != 0 {
		t.Fatalf("alarms on the honest answer: %+v", ev)
	}

	// A device that the current record of a rejected answer adds is still
	// kept and raises its alarm, with evidence from the verified lookup.
	f, anna, v, owner = monitored(t)
	stranger, _ := dearpost.NewDevice(anna.address, anna.identity, f.now)
	f.log.put(anna.next(t, stranger.Cert))
	f.tick()
	bad := func() dearpost.KTHistoryResponse {
		resp := f.log.history(anna.address, 1)
		resp.Base = make([]byte, 32)
		return resp
	}
	if ev, err = v.VerifyHistory(owner, 1, bad()); err == nil || !hasEvent(ev, EventDeviceUnconfirmed) {
		t.Fatalf("current record of a rejected answer: %v %+v", err, ev)
	}
	for i := 0; i < int(DeviceGrace/time.Hour)+1; i++ {
		f.tick()
	}
	ev, err = v.VerifyHistory(owner, 1, bad())
	if err == nil || !hasEvent(ev, AlarmUnknownDevice) {
		t.Fatalf("unknown device after the grace: %v %+v", err, ev)
	}
	alarmsVerify(t, ev, f.key.Public())
}

// A device that was switched off for three days, and whose first check
// after it fails once, neither asks the witnesses nor raises the overdue
// alarm: the run of failures starts with that check, not at the last
// success (section 16.8).
func TestOfflineDeviceNoOverdue(t *testing.T) {
	f, anna, v, _ := monitored(t)
	wk, _ := dearpost.NewSigningKey()
	v.Policy = func(string) Policy {
		return Policy{Witnesses: WitnessPolicy{Keys: map[string]dearpost.HybridPublicKey{"w.org": wk.Public()}, Quorum: 1}}
	}
	for i := 0; i < 72; i++ { // switched off: no check is even tried
		f.tick()
	}
	v.CheckFailed(anna.address) // back online, one transient failure
	if _, ws := v.WitnessesToAsk(anna.address, true); len(ws) != 0 {
		t.Fatalf("the first failure after 72 h off asks witnesses %v", ws)
	}
	// A letter that came meanwhile carries a fresh head of the log.
	if _, err := v.CheckSeen(f.log.head().Seen()); err != nil {
		t.Fatal(err)
	}
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("overdue on the first failed check after 72 h off: %v", err)
	}
	// Failures from then on count from that first failure.
	failFor(f, v, anna.address, OwnCheckOverdue-time.Hour)
	if _, err := v.CheckSeen(f.log.head().Seen()); err != nil {
		t.Fatal(err)
	}
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("overdue before 48 h of failures: %v", err)
	}
	failFor(f, v, anna.address, time.Hour)
	if _, err := v.CheckSeen(f.log.head().Seen()); err != nil {
		t.Fatal(err)
	}
	var a *AlarmError
	if err := v.OwnOverdue(anna.address); !errors.As(err, &a) {
		t.Fatalf("no alarm after 48 h of failures: %v", err)
	}
	// A clock that goes back adds nothing to the run and does not end it.
	// The heads from letters carry no cosignatures, so they do not show
	// the clock is behind (sawHead): the point the run reached 48 hours
	// comes back with the clock; the head recorded ahead of the clock
	// shows nothing, as when it came is not known, and the next head
	// brings the alarm back.
	o := v.st.Own[anna.address]
	f.now = f.now.Add(-2 * time.Hour)
	v.CheckFailed(anna.address)
	now := uint64(f.now.Unix())
	if got := v.st.Own[anna.address]; got.Run != o.Run || got.FailSince != o.FailSince || got.Due != now || got.Tried != now {
		t.Fatalf("the clock went back: run %+v, was %+v", got, o)
	}
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("alarm on a head recorded ahead of the clock: %v", err)
	}
	f.tick()
	if _, err := v.CheckSeen(f.log.head().Seen()); err != nil {
		t.Fatal(err)
	}
	if err := v.OwnOverdue(anna.address); !errors.As(err, &a) {
		t.Fatalf("no alarm after the clock went back and a head came: %v", err)
	}
}

// A device's first check ignores versions that an answer leaves out before
// the one that added the device: they are its siblings' to check, so no
// heads are needed to show they are old (section 16.8).
func TestFirstCheckSelfNeedsNoHeads(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t)) // version 1
	f.tick()
	f.log.put(anna.next(t)) // version 2
	f.tick()
	laptop, _ := dearpost.NewDevice(anna.address, anna.identity, f.now)
	f.log.put(anna.next(t, laptop.Cert)) // version 3 adds the laptop
	f.tick()
	v := f.verifier()
	owner := Owner{Address: anna.address, Identity: anna.identity.Public(), Self: laptop.ID,
		KnownDevice: func(id []byte) bool { return true }}
	// The answer starts after version 1, which is 3 hours old.
	ev, err := v.VerifyHistory(owner, 0, laterVersions(t, f.log, anna.address, 0, 1))
	var need *HeadsNeeded
	if errors.As(err, &need) || err != nil {
		t.Fatalf("first check from the version before the one that added the device: %v", err)
	}
	if hasEvent(ev, EventUncheckedBefore) {
		t.Fatalf("versions before the device reported unchecked: %+v", ev)
	}
	if s := v.MonitorSince(anna.address); s != 3 {
		t.Fatalf("checkpoint at %d", s)
	}
	// Where the answer does not show which version added the device, the
	// age rule stands.
	v = f.verifier()
	if _, err := v.VerifyHistory(owner, 0, laterVersions(t, f.log, anna.address, 0, 2)); !errors.As(err, &need) {
		t.Fatalf("answer starting with the device in it: %v", err)
	}
}
