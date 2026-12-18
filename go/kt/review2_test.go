package kt

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Regression tests for the second review of key transparency: each attack
// worked on earlier versions of this package and must now fail.

// verifyAt checks the answer of log l for an address, as a client that
// sends what it knows.
func verifyAt(v *Verifier, l *testLog, address string) error {
	rec, p := l.lookup(address, v.Since(address))
	_, err := v.VerifyLookup(address, rec, p)
	return err
}

// A log without witnesses shows one client generation 1, with a forged
// record, while everyone else stays in generation 0. Seen heads carry their
// time, so the two views meet as evidence of two generations at once, in
// both directions (section 16.12).
func TestParallelGenerations(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	honest := f.verifier()
	if err := verifyAt(honest, f.log, anna.address); err != nil {
		t.Fatal(err)
	}
	evil := newPerson(t, anna.address, f.now)
	g1 := newTestLogGen(t, f.log.name, f.key, &f.now, 1, []dearpost.AddressRecord{evil.next(t)})
	victim := f.verifier()
	if err := verifyAt(victim, g1, anna.address); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		f.tick()
		g1.close()
		if err := verifyAt(honest, f.log, anna.address); err != nil {
			t.Fatal(err)
		}
		if err := verifyAt(victim, g1, anna.address); err != nil {
			t.Fatal(err)
		}
	}
	vs := honest.SeenHeads(f.log.name)[0]
	gs := victim.SeenHeads(f.log.name)[0]

	// The victim holds generation 1, which started before the time of the
	// generation-0 head in the honest client's letter.
	_, err := victim.CheckSeen(vs)
	mustAlarm(t, err, dearpost.EvidenceBadGeneration, f.key.Public())

	// The honest client learns of generation 1 from the victim's letter.
	// The office still shows generation 0: the newer head is kept, and the
	// next head of generation 0 it verifies is later than it.
	need, err := honest.CheckSeen(gs)
	if err != nil || need == nil || !need.UnknownLog {
		t.Fatalf("need %+v, %v", need, err)
	}
	if err := honest.LearnLog(f.log.name, dearpost.KTLogResponse{Descriptor: f.log.desc, Head: f.log.head()}); err != nil {
		t.Fatalf("learn: %v", err)
	}
	f.tick()
	mustAlarm(t, verifyAt(honest, f.log, anna.address), dearpost.EvidenceBadGeneration, f.key.Public())

	// A newer-generation head with an earlier time than the client's is
	// evidence at once.
	late := f.verifier()
	if err := verifyAt(late, f.log, anna.address); err != nil {
		t.Fatal(err)
	}
	_, err = late.CheckSeen(gs)
	mustAlarm(t, err, dearpost.EvidenceBadGeneration, f.key.Public())
}

// Generations that follow each other raise nothing: a client of the old
// generation learns the new one from a letter.
func TestSuccessiveGenerations(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	old := f.verifier()
	if err := verifyAt(old, f.log, anna.address); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(10 * time.Minute)
	g1 := newTestLogGen(t, f.log.name, f.key, &f.now, 1, []dearpost.AddressRecord{anna.next(t)})
	f.now = f.now.Add(time.Hour)
	g1.close()
	moved := f.verifier()
	if err := verifyAt(moved, g1, anna.address); err != nil {
		t.Fatal(err)
	}
	need, err := old.CheckSeen(moved.SeenHeads(f.log.name)[0])
	if err != nil || need == nil || !need.UnknownLog {
		t.Fatalf("need %+v, %v", need, err)
	}
	if err := old.LearnLog(f.log.name, dearpost.KTLogResponse{Descriptor: g1.desc, Head: g1.head()}); err != nil {
		t.Fatal(err)
	}
	if need, err := old.CheckSeen(moved.SeenHeads(f.log.name)[0]); err != nil || need != nil {
		t.Fatalf("after learning: %+v, %v", need, err)
	}
	// The old generation's head in a letter is older than the new start.
	if _, err := moved.CheckSeen(f.log.head().Seen()); err != nil {
		t.Fatalf("old head: %v", err)
	}
}

// A seen head whose signed time is not the time of its head is a second
// head of the epoch.
func TestSeenHeadTime(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	v := f.verifier()
	if err := verifyAt(v, f.log, anna.address); err != nil {
		t.Fatal(err)
	}
	s := f.log.head().Seen()
	s.Time--
	sig, err := dearpost.SignCheckpoint(f.key, s.Checkpoint())
	if err != nil {
		t.Fatal(err)
	}
	s.Sig = sig
	_, err = v.CheckSeen(s)
	mustAlarm(t, err, dearpost.EvidenceSplitView, f.key.Public())
}

func alarmsOf(ev []Event) []Event {
	var out []Event
	for _, e := range ev {
		if e.Alarm() {
			out = append(out, e)
		}
	}
	return out
}

// monitored returns a fixture with Anna's first version checked by her
// device.
func monitored(t *testing.T) (*fixture, *person, *Verifier, Owner) {
	t.Helper()
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	v := f.verifier()
	owner := Owner{Address: anna.address, Identity: anna.identity.Public(), Self: anna.dev.ID,
		KnownDevice: func(id []byte) bool { return string(id) == string(anna.dev.ID) }}
	if ev, err := v.VerifyHistory(owner, 0, f.log.history(anna.address, 0)); err != nil || len(ev) != 0 {
		t.Fatalf("first check: %v %+v", err, ev)
	}
	return f, anna, v, owner
}

// rebind puts a version of Anna's address under another identity key.
func rebind(t *testing.T, anna *person, now time.Time) dearpost.AddressRecord {
	evil := newPerson(t, anna.address, now)
	evil.version = anna.version
	return evil.next(t)
}

// A lookup of the device's own address moves the anchor, not the point the
// history check starts from: the version it accepted is still checked.
func TestOwnLookupKeepsMonitoring(t *testing.T) {
	f, anna, v, owner := monitored(t)
	f.log.put(rebind(t, anna, f.now))
	f.tick()
	if err := verifyAt(v, f.log, anna.address); err != nil {
		t.Fatalf("lookup: %v", err)
	}
	since := v.MonitorSince(anna.address)
	if since != 1 {
		t.Fatalf("history since %d after an own lookup", since)
	}
	// An answer to another since is refused before it is read.
	if _, err := v.VerifyHistory(owner, 2, f.log.history(anna.address, 2)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("history since the anchor: %v", err)
	}
	ev, err := v.VerifyHistory(owner, since, f.log.history(anna.address, since))
	if err != nil || len(alarmsOf(ev)) != 1 || alarmsOf(ev)[0].Kind != AlarmIdentityChanged {
		t.Fatalf("history after an own lookup: %v %+v", err, ev)
	}
	if err := VerifyEvidence(*alarmsOf(ev)[0].Evidence, f.key.Public()); err != nil {
		t.Fatalf("evidence: %v", err)
	}
}

// The device's own uploads are checked without being reported back.
func TestOwnUploadNotReported(t *testing.T) {
	f, anna, v, owner := monitored(t)
	second, _ := dearpost.NewDevice(anna.address, anna.identity, f.now)
	r2 := anna.next(t, second.Cert)
	f.log.put(r2)
	if err := verifyAt(v, f.log, anna.address); err != nil {
		t.Fatal(err)
	}
	v.RecordUpload(anna.address, r2)
	f.tick()
	// A sibling adds a device the owner's devices do not know.
	third, _ := dearpost.NewDevice(anna.address, anna.identity, f.now)
	f.log.put(anna.next(t, third.Cert))
	f.tick()
	since := v.MonitorSince(anna.address)
	ev, err := v.VerifyHistory(owner, since, f.log.history(anna.address, since))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ev {
		if bytes.Equal(e.DeviceID, second.ID) {
			t.Fatalf("own upload reported back: %+v", ev)
		}
	}
	if !hasEvent(ev, EventDeviceUnconfirmed) {
		t.Fatalf("sibling's unknown device not reported: %+v", ev)
	}
	// An upload whose record differs from what the log holds is no excuse.
	f2, anna2, v2, owner2 := monitored(t)
	mine := anna2.next(t)
	anna2.version--
	evil := rebind(t, anna2, f2.now)
	f2.log.put(evil)
	f2.tick()
	v2.RecordUpload(anna2.address, mine)
	since = v2.MonitorSince(anna2.address)
	ev, err = v2.VerifyHistory(owner2, since, f2.log.history(anna2.address, since))
	if err != nil || len(alarmsOf(ev)) != 1 {
		t.Fatalf("rebind at the version of an own upload: %v %+v", err, ev)
	}
}

// Within one generation the history starts at the version the last check
// ended at, while the post office must still keep it; the current record is
// checked all the same.
func TestHistoryMustNotSkip(t *testing.T) {
	f, anna, v, owner := monitored(t)
	f.log.put(rebind(t, anna, f.now))
	f.tick()
	resp := f.log.history(anna.address, 1)
	leaf, _ := LeafFromWire(resp.Lookup.KTProof.Leaf)
	h := leaf.History()
	resp.From, resp.Base, resp.Versions = leaf.Version, hb(h), nil
	ev, err := v.VerifyHistory(owner, 1, resp)
	if !errors.Is(err, ErrHistorySkipped) || len(alarmsOf(ev)) != 1 || alarmsOf(ev)[0].Kind != AlarmIdentityChanged {
		t.Fatalf("skipped history: %v %+v", err, ev)
	}
	if err := VerifyEvidence(*alarmsOf(ev)[0].Evidence, f.key.Public()); err != nil {
		t.Fatalf("evidence of the current record: %v", err)
	}
	// The checkpoint did not move: the honest answer still checks.
	if s := v.MonitorSince(anna.address); s != 1 {
		t.Fatalf("checkpoint moved to %d", s)
	}
	ev, err = v.VerifyHistory(owner, 1, f.log.history(anna.address, 1))
	if err != nil || len(alarmsOf(ev)) != 1 {
		t.Fatalf("honest answer: %v %+v", err, ev)
	}

	// A device that was away longer than the post office keeps versions
	// still gets the current version: an answer without it is skipped,
	// with the current record checked against what the device knew.
	f, anna, v, owner = monitored(t)
	second, _ := dearpost.NewDevice(anna.address, anna.identity, f.now)
	f.log.put(anna.next(t, second.Cert))
	f.tick()
	f.now = f.now.Add(HistoryWindow)
	f.log.close()
	resp = f.log.history(anna.address, 1)
	leaf, _ = LeafFromWire(resp.Lookup.KTProof.Leaf)
	h = leaf.History()
	resp.From, resp.Base, resp.Versions = leaf.Version, hb(h), nil
	ev, err = v.VerifyHistory(owner, 1, resp)
	if !errors.Is(err, ErrHistorySkipped) || !hasEvent(ev, EventDeviceUnconfirmed) {
		t.Fatalf("after the window: %v %+v", err, ev)
	}
}

// A new generation cannot start the history after the version the last
// check ended at; one that restores an older version is an event to upload
// the record again, and a rebind in it is an alarm.
func TestHistoryAcrossGenerations(t *testing.T) {
	f, anna, v, owner := monitored(t)
	bad := rebind(t, anna, f.now)
	f.now = f.now.Add(10 * time.Minute)
	g := newTestLogGen(t, f.log.name, f.key, &f.now, 1, []dearpost.AddressRecord{bad})
	// Asked since 1, the new generation answers from version 1 on.
	resp := g.history(anna.address, 1)
	leaf, _ := LeafFromWire(resp.Lookup.KTProof.Leaf)
	h := leaf.History()
	resp.From, resp.Base, resp.Versions = leaf.Version, hb(h), nil
	ev, err := v.VerifyHistory(owner, 1, resp)
	if !errors.Is(err, ErrHistoryRestart) || len(alarmsOf(ev)) != 1 {
		t.Fatalf("new generation from the last check: %v %+v", err, ev)
	}
	if s := v.MonitorSince(anna.address); s != 0 {
		t.Fatalf("after a new generation the device asks since %d", s)
	}
	ev, err = v.VerifyHistory(owner, 0, g.history(anna.address, 0))
	if err != nil || len(alarmsOf(ev)) != 1 || alarmsOf(ev)[0].Kind != AlarmIdentityChanged {
		t.Fatalf("new generation from its start: %v %+v", err, ev)
	}

	// The same record in the new generation: nothing to report.
	f, anna, v, owner = monitored(t)
	cur := f.log.history(anna.address, 0).Versions[0].Record
	f.now = f.now.Add(10 * time.Minute)
	g = newTestLogGen(t, f.log.name, f.key, &f.now, 1, []dearpost.AddressRecord{cur})
	since := v.MonitorSince(anna.address)
	if _, err := v.VerifyHistory(owner, since, g.history(anna.address, since)); !errors.Is(err, ErrHistoryRestart) {
		t.Fatalf("history since 1 in a new generation: %v", err)
	}
	// Nothing but the window the old generation could not be checked in.
	ev, err = v.VerifyHistory(owner, v.MonitorSince(anna.address), g.history(anna.address, 0))
	if err != nil || len(ev) != 1 || ev[0].Kind != EventGenerationGap || ev[0].Until != uint64(f.now.Unix()) || ev[0].Since == 0 || ev[0].Since > ev[0].Until {
		t.Fatalf("same record: %v %+v", err, ev)
	}

	// A restore to an older version of the owner's own records.
	f, anna, v, owner = monitored(t)
	first := f.log.history(anna.address, 0).Versions[0].Record
	second, _ := dearpost.NewDevice(anna.address, anna.identity, f.now)
	r2 := anna.next(t, second.Cert)
	f.log.put(r2)
	v.RecordUpload(anna.address, r2)
	f.tick()
	if _, err := v.VerifyHistory(owner, 1, f.log.history(anna.address, 1)); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(10 * time.Minute)
	g = newTestLogGen(t, f.log.name, f.key, &f.now, 1, []dearpost.AddressRecord{first})
	ev, err = v.VerifyHistory(owner, 0, g.history(anna.address, 0))
	if err == nil {
		t.Fatalf("since 0 accepted before the device learnt the generation: %+v", ev)
	}
	if _, err := v.VerifyHistory(owner, 2, g.history(anna.address, 2)); !errors.Is(err, ErrHistoryRestart) {
		t.Fatalf("restored, since 2: %v", err)
	}
	ev, err = v.VerifyHistory(owner, 0, g.history(anna.address, 0))
	if err != nil || len(alarmsOf(ev)) != 0 || !hasEvent(ev, EventRestored) {
		t.Fatalf("restored: %v %+v", err, ev)
	}
	r, ok := v.Restored(anna.address)
	if !ok || r.Version != 1 || r.Record.Version != 2 {
		t.Fatalf("restored state: %+v %v", r, ok)
	}
	// The owner uploads the record again with the next version.
	again, err := dearpost.NewRecord(anna.identity, anna.address, 2, r.Record.Devices, r.Record.Revoked)
	if err != nil {
		t.Fatal(err)
	}
	g.put(again)
	if err := verifyAt(v, g, anna.address); err != nil {
		t.Fatal(err)
	}
	v.RecordUpload(anna.address, again)
	if _, ok := v.Restored(anna.address); ok {
		t.Fatal("still restored after the upload")
	}
	g.close()
	ev, err = v.VerifyHistory(owner, 1, g.history(anna.address, 1))
	if err != nil || len(ev) != 0 {
		t.Fatalf("after the upload: %v %+v", err, ev)
	}
}

// Only verified answers of the post office count towards the alarm for a
// history that cannot be checked: a lookup with a fresh head does, a stale
// head does not (section 16.8).
func TestOverdueCountsVerifiedAnswers(t *testing.T) {
	f, anna, v, _ := monitored(t)
	failFor(f, v, anna.address, OwnCheckOverdue+time.Hour)
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("no answer yet: %v", err)
	}
	if err := verifyAt(v, f.log, anna.address); err != nil {
		t.Fatal(err)
	}
	var a *AlarmError
	if err := v.OwnOverdue(anna.address); !errors.As(err, &a) {
		t.Fatalf("verified answers while the history fails: %v", err)
	}

	// An office whose heads do not verify (here: no epoch closed, as when
	// its witnesses are away and it cannot publish) raises nothing.
	f, anna, v, _ = monitored(t)
	v.CheckFailed(anna.address)
	for i := 0; i < int(OwnCheckOverdue/time.Hour)+1; i++ {
		f.now = f.now.Add(time.Hour)
		v.CheckFailed(anna.address)
	}
	if err := verifyAt(v, f.log, anna.address); err == nil {
		t.Fatal("stale head verified")
	}
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("unverified answers counted: %v", err)
	}
	// Answers are kept only for the domains of own addresses.
	if len(v.st.Answered) > 1 {
		t.Fatalf("answers kept for %d domains", len(v.st.Answered))
	}
}
