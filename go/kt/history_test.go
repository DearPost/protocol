package kt

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// An answer that fails a check after its lookup verified still has the
// current record checked, and the failed check counts towards the overdue
// alarm (section 16.8).
func TestMalformedHistoryChecksCurrent(t *testing.T) {
	for _, mode := range []string{"bad base", "from before since", "versions out of order"} {
		f, anna, v, owner := monitored(t)
		second, _ := dearpost.NewDevice(anna.address, anna.identity, f.now)
		f.log.put(anna.next(t, second.Cert))
		f.tick()
		f.log.put(rebind(t, anna, f.now))
		f.tick()
		answer := func() dearpost.KTHistoryResponse {
			resp := f.log.history(anna.address, 1)
			switch mode {
			case "bad base":
				resp.Base = bytes.Repeat([]byte{7}, 32)
			case "from before since":
				resp.From = 0
			case "versions out of order":
				resp.Versions[0], resp.Versions[1] = resp.Versions[1], resp.Versions[0]
			}
			return resp
		}
		ev, err := v.VerifyHistory(owner, 1, answer())
		if err == nil || len(alarmsOf(ev)) != 1 || alarmsOf(ev)[0].Kind != AlarmIdentityChanged {
			t.Fatalf("%s: %v %+v", mode, err, ev)
		}
		if err := VerifyEvidence(*alarmsOf(ev)[0].Evidence, f.key.Public()); err != nil {
			t.Fatalf("%s: evidence: %v", mode, err)
		}
		if s := v.MonitorSince(anna.address); s != 1 {
			t.Fatalf("%s: checkpoint moved to %d", mode, s)
		}
		// The office answers, but the history cannot be checked, for as
		// long as the device checks: the run started with the first
		// rejection.
		for i := 0; i < int(OwnCheckOverdue/time.Hour); i++ {
			f.tick()
			if _, err := v.VerifyHistory(owner, 1, answer()); err == nil {
				t.Fatalf("%s: accepted later", mode)
			}
		}
		var a *AlarmError
		if err := v.OwnOverdue(anna.address); !errors.As(err, &a) {
			t.Fatalf("%s: no overdue alarm: %v", mode, err)
		}
	}
}

// laterVersions builds an answer that starts after version from: what an
// office sends when it no longer keeps the versions before.
func laterVersions(t *testing.T, l *testLog, address string, since, from uint64) dearpost.KTHistoryResponse {
	t.Helper()
	resp := l.history(address, since)
	var prev Hash
	for _, v := range l.recs[address] {
		if v.rec.Version == from {
			prev = v.history
		}
	}
	var keep []dearpost.KTVersion
	for _, kv := range resp.Versions {
		if kv.Record.Version > from {
			keep = append(keep, kv)
		}
	}
	resp.From, resp.Base, resp.Versions = from, hb(prev), keep
	return resp
}

// An answer that starts after the device's checkpoint is accepted only if
// the first version it shows entered the tree long enough ago that the
// office no longer keeps the one before: by the signed time of its epoch's
// head (section 16.8).
func TestLateHistoryNeedsOldHeads(t *testing.T) {
	// The device checked version 1 and was away for 31 days; versions 2
	// and 3 were made after away1, version 4 after away2.
	setup := func(away1, away2 time.Duration) (*fixture, *person, *Verifier, Owner, dearpost.KTHistoryResponse) {
		f, anna, v, owner := monitored(t)
		f.now = f.now.Add(away1)
		f.log.close()
		second, _ := dearpost.NewDevice(anna.address, anna.identity, f.now)
		f.log.put(anna.next(t, second.Cert)) // version 2, dropped from the answer
		f.tick()
		f.log.put(anna.next(t)) // version 3
		f.tick()
		f.now = f.now.Add(away2)
		f.log.close()
		f.log.put(anna.next(t)) // version 4
		f.tick()
		return f, anna, v, owner, laterVersions(t, f.log, anna.address, 1, 2)
	}

	// Version 3 entered 31 days ago: version 2 is gone for good.
	away := 31 * 24 * time.Hour
	f, anna, v, owner, resp := setup(0, away)
	ev, err := v.VerifyHistory(owner, 1, resp)
	var need *HeadsNeeded
	if !errors.As(err, &need) || need.Log != f.log.name || need.To != f.log.head().Head.Epoch || len(ev) != 0 {
		t.Fatalf("late answer without heads: %v %+v", err, ev)
	}
	if s := v.MonitorSince(anna.address); s != 1 {
		t.Fatalf("checkpoint moved to %d before the heads", s)
	}
	heads := f.log.headRange(need.Epoch, need.To).Heads
	if ev, err = v.VerifyHistoryHeads(owner, 1, resp, heads); err != nil || !hasEvent(ev, EventUncheckedBefore) {
		t.Fatalf("late answer with heads: %v %+v", err, ev)
	}
	if s := v.MonitorSince(anna.address); s != 4 {
		t.Fatalf("checkpoint %d after the late answer", s)
	}

	// Version 3 entered an hour ago: the office still keeps version 2 and
	// skips it, however old the checkpoint.
	f, _, v, owner, resp = setup(away, 0)
	_, err = v.VerifyHistory(owner, 1, resp)
	if !errors.As(err, &need) {
		t.Fatalf("young late answer: %v", err)
	}
	if _, err := v.VerifyHistoryHeads(owner, 1, resp, f.log.headRange(need.Epoch, need.To).Heads); !errors.Is(err, ErrHistorySkipped) {
		t.Fatalf("young late answer with heads: %v", err)
	}

	// A checkpoint younger than the office keeps versions for allows no
	// late answer at all.
	_, _, v, owner, resp = setup(0, 0)
	if _, err := v.VerifyHistory(owner, 1, resp); !errors.Is(err, ErrHistorySkipped) {
		t.Fatalf("late answer to a fresh checkpoint: %v", err)
	}

	// Heads the device could not get, or that do not end at the answer's
	// head, prove nothing.
	f, _, v, owner, resp = setup(0, away)
	if _, err := v.VerifyHistoryHeads(owner, 1, resp, []dearpost.TreeHead{}); !errors.Is(err, ErrHistorySkipped) {
		t.Fatalf("without heads: %v", err)
	}
	heads = f.log.headRange(need.Epoch, f.log.head().Head.Epoch-1).Heads
	if _, err := v.VerifyHistoryHeads(owner, 1, resp, heads); !errors.Is(err, ErrHistorySkipped) {
		t.Fatalf("heads short of the answer's head: %v", err)
	}
	heads = f.log.headRange(need.Epoch, f.log.head().Head.Epoch).Heads
	heads[0].Time = heads[len(heads)-1].Time // breaks the chain
	if _, err := v.VerifyHistoryHeads(owner, 1, resp, heads); !errors.Is(err, ErrHistorySkipped) {
		t.Fatalf("heads off the chain: %v", err)
	}

	// An answer that ends before the current version, or shows no version
	// although the device's checkpoint is older, skips.
	_, _, v, owner, resp = setup(0, away)
	leaf, _ := LeafFromWire(resp.Lookup.KTProof.Leaf)
	h := leaf.History()
	resp.From, resp.Base, resp.Versions = leaf.Version, hb(h), nil
	if _, err := v.VerifyHistoryHeads(owner, 1, resp, nil); !errors.Is(err, ErrHistorySkipped) {
		t.Fatalf("no versions: %v", err)
	}
}

// A device that checks for the first time late, after versions it did not
// see, is told so, even when its own device is in the first version shown;
// the answer may start late only after versions the office may drop
// (section 16.8).
func TestFirstCheckLate(t *testing.T) {
	for _, away := range []time.Duration{0, 31 * 24 * time.Hour} {
		f := newFixture(t)
		anna := newPerson(t, "anna@example.org", f.now)
		f.log.put(anna.next(t))
		f.tick()
		laptop, _ := dearpost.NewDevice(anna.address, anna.identity, f.now)
		f.log.put(anna.next(t, laptop.Cert))
		f.tick()
		f.log.put(anna.next(t))
		f.tick()
		f.now = f.now.Add(away)
		f.log.close()
		f.log.put(anna.next(t))
		f.tick()
		v := f.verifier()
		owner := Owner{Address: anna.address, Identity: anna.identity.Public(), Self: laptop.ID,
			KnownDevice: func(id []byte) bool { return bytes.Equal(id, anna.dev.ID) || bytes.Equal(id, laptop.ID) }}
		resp := laterVersions(t, f.log, anna.address, 0, 2)
		_, err := v.VerifyHistory(owner, 0, resp)
		var need *HeadsNeeded
		if !errors.As(err, &need) {
			t.Fatalf("away %s: late first answer without heads: %v", away, err)
		}
		ev, err := v.VerifyHistoryHeads(owner, 0, resp, f.log.headRange(need.Epoch, need.To).Heads)
		switch {
		case away == 0 && !errors.Is(err, ErrHistorySkipped):
			t.Fatalf("first answer that skips kept versions: %v %+v", err, ev)
		case away != 0 && (err != nil || !hasEvent(ev, EventUncheckedBefore)):
			t.Fatalf("late first check: %v %+v", err, ev)
		}
	}

	// In a new generation the history starts at the address's first
	// version in it, with base zero: no age to prove.
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	anna.next(t)
	anna.next(t)
	g := newTestLogGen(t, f.log.name, f.key, &f.now, 1, []dearpost.AddressRecord{anna.next(t)})
	v := f.verifier()
	owner := Owner{Address: anna.address, Identity: anna.identity.Public(), Self: anna.dev.ID,
		KnownDevice: func(id []byte) bool { return bytes.Equal(id, anna.dev.ID) }}
	resp := g.history(anna.address, 0)
	if resp.From != 2 || !bytes.Equal(resp.Base, make([]byte, 32)) {
		t.Fatalf("generation answer from %d", resp.From)
	}
	if ev, err := v.VerifyHistory(owner, 0, resp); err != nil || !hasEvent(ev, EventUncheckedBefore) {
		t.Fatalf("first check in a new generation: %v %+v", err, ev)
	}
}

// Heads the log signed reach the device in letters and witness reports.
// They show that the log kept publishing, so the overdue alarm cannot be
// silenced by an office that refuses one device's history requests
// (section 16.8).
func TestOverdueFromSignedHeads(t *testing.T) {
	f, anna, v, _ := monitored(t)
	failFor(f, v, anna.address, OwnCheckOverdue+time.Hour)
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("nothing heard: %v", err)
	}
	// A head from the future does not count.
	f.now = f.now.Add(-time.Hour)
	if _, err := v.CheckSeen(f.log.head().Seen()); err != nil {
		t.Fatal(err)
	}
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("future head counted: %v", err)
	}
	f.now = f.now.Add(time.Hour)
	if _, err := v.CheckSeen(f.log.head().Seen()); err != nil {
		t.Fatal(err)
	}
	var a *AlarmError
	if err := v.OwnOverdue(anna.address); !errors.As(err, &a) {
		t.Fatalf("letter head: %v", err)
	}
	// A head that does not verify does not count.
	f, anna, v, _ = monitored(t)
	failFor(f, v, anna.address, OwnCheckOverdue+time.Hour)
	s := f.log.head().Seen()
	s.Time++
	if _, err := v.CheckSeen(s); !errors.Is(err, ErrIgnored) {
		t.Fatalf("forged head: %v", err)
	}
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("forged head counted: %v", err)
	}
}

func TestWitnessReportsForOverdue(t *testing.T) {
	wk, _ := dearpost.NewSigningKey()
	other, _ := dearpost.NewSigningKey()
	policy := func(string) Policy {
		return Policy{Witnesses: WitnessPolicy{Keys: map[string]dearpost.HybridPublicKey{"w.org": wk.Public()}, Quorum: 1}}
	}
	var f *fixture
	report := func(key *dearpost.SigningKey, witness string, head *dearpost.SignedHead, stall *dearpost.KTStall) dearpost.KTWitnessReport {
		rep := dearpost.KTWitnessReport{Witness: witness, Log: f.log.name, Time: uint64(f.now.Unix()), Head: head, Stalled: stall,
			Restarts: []dearpost.KTRestart{}, Evidence: []dearpost.KTEvidence{}}
		if err := rep.Sign(key); err != nil {
			t.Fatal(err)
		}
		return rep
	}
	// overdue fails the checks of a fresh device hourly until the run
	// reaches OwnCheckOverdue, and returns a head from early in the run,
	// the last a witness the office cut off holds, and one fresh but from
	// before the due point.
	overdue := func() (*person, *Verifier, dearpost.SignedHead, dearpost.SignedHead) {
		var anna *person
		var v *Verifier
		f, anna, v, _ = monitored(t)
		v.Policy = policy
		start := f.now
		failFor(f, v, anna.address, 10*time.Hour)
		old := f.log.head()
		failFor(f, v, anna.address, OwnCheckOverdue-11*time.Hour)
		late := f.log.head()
		// No witness is asked before the run reaches OwnCheckOverdue.
		if log, ws := v.WitnessesToAsk(anna.address, true); log != "" || ws != nil {
			t.Fatalf("asked early: %s %v", log, ws)
		}
		failFor(f, v, anna.address, time.Hour)
		if f.now.Sub(start) != OwnCheckOverdue {
			t.Fatal("test set-up")
		}
		return anna, v, old, late
	}

	anna, v, old, late := overdue()
	log, ws := v.WitnessesToAsk(anna.address, true)
	if log != f.log.name || len(ws) != 1 || ws[0] != "w.org" {
		t.Fatalf("witnesses to ask: %s %v", log, ws)
	}
	// Asking is not an answer: until the witness answers, the device asks
	// again at its next failed check.
	if _, ws := v.WitnessesToAsk(anna.address, true); len(ws) != 1 {
		t.Fatal("not asked again before the witness answered")
	}
	h := f.log.head()
	forged := h
	forged.Head.Time++
	tampered := report(wk, "w.org", &h, nil)
	tampered.Time++ // signed fields
	for name, rep := range map[string]dearpost.KTWitnessReport{
		"another witness's name": report(wk, "x.org", &h, nil),
		"wrong key":              report(other, "w.org", &h, nil),
		"no head":                report(wk, "w.org", nil, nil),
		"head not the log's":     report(wk, "w.org", &forged, nil),
		"tampered":               tampered,
	} {
		if err := v.CheckWitnessReport(anna.address, "w.org", rep); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := v.CheckWitnessReport(anna.address, "x.org", report(other, "x.org", &h, nil)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a witness the policy does not list: %v", err)
	}
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("bad reports counted: %v", err)
	}
	// A witness that answered, even with a report that does not verify,
	// is asked again a day later at the earliest.
	if _, ws := v.WitnessesToAsk(anna.address, true); ws != nil {
		t.Fatal("asked again at once after an answer")
	}
	f.now = f.now.Add(witnessEvery + witnessJitter)
	if _, ws := v.WitnessesToAsk(anna.address, true); len(ws) != 1 {
		t.Fatal("not asked again a day later")
	}

	// A witness the office stopped updating reports an old head: it
	// verifies, so the device waits a day before asking again, but it
	// shows nothing. A stall whose head ahead the log did not sign shows
	// nothing either.
	anna, v, old, late = overdue()
	h = f.log.head()
	forged = h
	forged.Head.Time++
	if err := v.CheckWitnessReport(anna.address, "w.org", report(wk, "w.org", &old, &dearpost.KTStall{Epoch: old.Head.Epoch + 1, Ahead: &forged})); err != nil {
		t.Fatal(err)
	}
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("stale head counted: %v", err)
	}
	if _, ws := v.WitnessesToAsk(anna.address, true); ws != nil {
		t.Fatal("asked again at once after a report")
	}
	f.now = f.now.Add(witnessEvery - time.Minute)
	if _, ws := v.WitnessesToAsk(anna.address, true); ws != nil {
		t.Fatal("asked again within a day of a stale report")
	}

	// A witness an epoch behind reports a fresh head from just before the
	// due point: the log publishes, so its witnesses hold a head past that
	// point MaxHeadAge later, and are asked again then, not a day later.
	anna, v, old, late = overdue()
	if err := v.CheckWitnessReport(anna.address, "w.org", report(wk, "w.org", &late, nil)); err != nil {
		t.Fatal(err)
	}
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("head before the due point counted: %v", err)
	}
	failFor(f, v, anna.address, 2*time.Hour)
	if _, ws := v.WitnessesToAsk(anna.address, true); ws != nil {
		t.Fatal("asked again before MaxHeadAge passed")
	}
	f.now = f.now.Add(MaxHeadAge - 2*time.Hour)
	if _, ws := v.WitnessesToAsk(anna.address, true); len(ws) != 1 {
		t.Fatal("not asked again MaxHeadAge after the due point")
	}
	// The head ahead of a stall, signed by the log, shows the log kept
	// publishing.
	h = f.log.head()
	if err := v.CheckWitnessReport(anna.address, "w.org", report(wk, "w.org", &old, &dearpost.KTStall{Epoch: old.Head.Epoch + 1, Last: &old, Ahead: &h})); err != nil {
		t.Fatal(err)
	}
	var a *AlarmError
	if err := v.OwnOverdue(anna.address); !errors.As(err, &a) {
		t.Fatalf("head ahead of a stall: %v", err)
	}
	// So does a current head, for a device whose run started later.
	f, anna, v, _ = monitored(t)
	v.Policy = policy
	failFor(f, v, anna.address, OwnCheckOverdue+3*time.Hour)
	h = f.log.head()
	if err := v.CheckWitnessReport(anna.address, "w.org", report(wk, "w.org", &h, nil)); err != nil {
		t.Fatal(err)
	}
	if err := v.OwnOverdue(anna.address); !errors.As(err, &a) {
		t.Fatalf("witness report: %v", err)
	}
	// With the alarm due, nobody is asked any more.
	failFor(f, v, anna.address, 25*time.Hour)
	if _, ws := v.WitnessesToAsk(anna.address, true); ws != nil {
		t.Fatal("asked with the alarm due")
	}
	if _, ws := v.WitnessesToAsk(anna.address, false); ws != nil {
		t.Fatal("asked for the network with the alarm due")
	}
}

// A device away for longer than the post office keeps versions, whose log
// started a new generation meanwhile and whose address did not change,
// still asks since the version it checked last: it does not know the new
// generation yet. The honest answer holds no version at all. The device
// must ask again from the start of the generation (section 16.8).
func TestUnchangedAddressInNewGeneration(t *testing.T) {
	for _, away := range []time.Duration{2 * time.Hour, checkpointKept - time.Hour, checkpointKept + time.Hour, 365 * 24 * time.Hour} {
		for _, versions := range []int{1, 3} {
			f, anna, v, owner := monitored(t)
			last := anna.next(t)
			for anna.version < uint64(versions) {
				last = anna.next(t)
			}
			// What the new generation starts with: the version the device
			// checked, or a later one it did not see.
			if versions == 1 {
				last = f.log.recs[anna.address][0].rec
			}
			f.now = f.now.Add(away)
			g := newTestLogGen(t, f.log.name, f.key, &f.now, 1, []dearpost.AddressRecord{last})
			f.now = f.now.Add(time.Hour)
			g.close()
			since := v.MonitorSince(anna.address)
			if since != 1 {
				t.Fatalf("since %d", since)
			}
			resp := g.history(anna.address, since)
			if versions == 1 && len(resp.Versions) != 0 {
				t.Fatalf("the answer holds %d versions", len(resp.Versions))
			}
			if versions == 1 {
				if _, err := v.VerifyHistory(owner, since, resp); !errors.Is(err, ErrHistoryRestart) {
					t.Fatalf("away %s: %v", away, err)
				}
				if since = v.MonitorSince(anna.address); since != 0 {
					t.Fatalf("away %s: asks again since %d", away, since)
				}
				resp = g.history(anna.address, 0)
			}
			ev, err := v.VerifyHistory(owner, since, resp)
			if err != nil || !hasEvent(ev, EventGenerationGap) || len(alarmsOf(ev)) != 0 {
				t.Fatalf("away %s, version %d: %v %+v", away, versions, err, ev)
			}
			if s := v.MonitorSince(anna.address); s != last.Version {
				t.Fatalf("away %s: the checkpoint is at %d", away, s)
			}
		}
	}
}

// Answers without versions, or with fewer than they claim, never crash the
// check, whatever the device knows.
func TestHistoryWithoutVersions(t *testing.T) {
	f, anna, v, owner := monitored(t)
	for anna.version < 4 {
		f.log.put(anna.next(t))
		f.tick()
	}
	f.now = f.now.Add(40 * 24 * time.Hour)
	f.log.close()
	first := f.verifier()
	g := newTestLogGen(t, f.log.name, f.key, &f.now, 1, []dearpost.AddressRecord{f.log.recs[anna.address][2].rec})
	same := newTestLogGen(t, f.log.name, f.key, &f.now, 1, []dearpost.AddressRecord{f.log.recs[anna.address][0].rec})
	f.now = f.now.Add(time.Hour)
	f.log.close()
	g.close()
	same.close()
	for _, l := range []*testLog{f.log, g, same} {
		for _, c := range []struct {
			v     *Verifier
			since uint64
		}{{v, 1}, {first, 0}} {
			for from := uint64(0); from <= 5; from++ {
				for _, keep := range []int{0, 1} {
					for _, base := range [][]byte{make([]byte, 32), bytes.Repeat([]byte{1}, 32), nil} {
						resp := l.history(anna.address, c.since)
						resp.From = from
						if base != nil {
							resp.Base = base
						}
						resp.Versions = resp.Versions[:min(keep, len(resp.Versions))]
						state, _ := c.v.Export()
						_, _ = c.v.VerifyHistory(owner, c.v.MonitorSince(anna.address), resp)
						if err := c.v.Import(state); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
		}
	}
}

// An alarm about a version that waits for the tree carries evidence that
// verifies also when the device had checked an earlier waiting version
// already, which the answer therefore leaves out (section 16.11).
func TestEvidenceAfterCheckedPendingVersion(t *testing.T) {
	for checked := 1; checked <= 2; checked++ {
		f, anna, v, owner := monitored(t)
		check := func() []Event {
			t.Helper()
			since := v.MonitorSince(anna.address)
			ev, err := v.VerifyHistory(owner, since, f.log.history(anna.address, since))
			if err != nil {
				t.Fatal(err)
			}
			alarmsVerify(t, ev, f.key.Public())
			return ev
		}
		for range checked {
			f.log.put(anna.next(t)) // waits for the tree
		}
		if ev := check(); len(ev) != 0 {
			t.Fatalf("%+v", ev)
		}
		f.log.put(rebind(t, anna, f.now))
		if ev := alarmsOf(check()); len(ev) != 1 || ev[0].Kind != AlarmIdentityChanged {
			t.Fatalf("%d versions checked while they waited: %+v", checked, ev)
		}
	}
}

// A device knows a version of its address from a lookup, and its first
// history check comes after later ones entered the tree. The versions of the
// answer show that the log did not go back on the one it knows
// (section 16.8).
func TestFirstHistoryCheckAfterLookup(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	f.log.put(anna.next(t))
	f.tick()
	early := f.verifier()
	if _, err := look(early, f.log, anna.address); err != nil {
		t.Fatal(err)
	}
	state, err := early.Export()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		f.log.put(anna.next(t))
		f.tick()
	}
	owner := Owner{Address: anna.address, Identity: anna.identity.Public(), KnownDevice: func([]byte) bool { return true }}
	check := func(log *testLog, change func(*dearpost.KTHistoryResponse)) (*Verifier, error) {
		v := f.verifier()
		if err := v.Import(state); err != nil {
			t.Fatal(err)
		}
		resp := log.history(anna.address, 0)
		if change != nil {
			change(&resp)
		}
		_, err := v.VerifyHistory(owner, 0, resp)
		return v, err
	}
	v, err := check(f.log, nil)
	if err != nil || v.Since(anna.address) != 3 || v.MonitorSince(anna.address) != 3 {
		t.Fatalf("an honest history: %v, knows %d", err, v.Since(anna.address))
	}

	// Without the versions that show it, or with some that do not lead to
	// the current one, the device knows no more than before.
	for name, change := range map[string]func(*dearpost.KTHistoryResponse){
		"no versions":      func(r *dearpost.KTHistoryResponse) { r.From, r.Versions = 3, nil },
		"another epoch":    func(r *dearpost.KTHistoryResponse) { r.Versions[1].Epoch-- },
		"another base":     func(r *dearpost.KTHistoryResponse) { r.Base = bytes.Repeat([]byte{7}, 32) },
		"a malformed base": func(r *dearpost.KTHistoryResponse) { r.Base = nil },
	} {
		if v, err := check(f.log, change); err == nil || v.Since(anna.address) != 1 {
			t.Fatalf("%s: %v, knows %d", name, err, v.Since(anna.address))
		}
	}
	// A log that holds another history of the version the device knows.
	other := newTestLog(t, f.log.name, f.key, &f.now)
	other.close()
	for _, ver := range f.log.recs[anna.address] {
		other.put(ver.rec)
		other.close()
	}
	if v, err := check(other, nil); err == nil || v.Since(anna.address) != 1 {
		t.Fatalf("another history of version 1: %v, knows %d", err, v.Since(anna.address))
	}
}
