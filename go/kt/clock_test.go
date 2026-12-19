package kt

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// The device clock, saved state and the owner's quiet notice (section
// 16.8).

// hidingOffice is an office that swapped Anna's identity for an hour and
// then refuses her device's history while its log keeps publishing. The
// device clock is the real time plus *skew.
func hidingOffice(t *testing.T) (*fixture, *person, *Verifier, func(*dearpost.SignedHead) dearpost.KTWitnessReport, *time.Duration) {
	t.Helper()
	f, anna, v, _ := monitored(t)
	report := witnessed(t, f, v)
	f.log.put(rebind(t, anna, f.now)) // version 2: another identity
	anna.version++
	f.tick()
	f.log.put(anna.next(t)) // version 3: Anna's identity again
	f.tick()
	skew := new(time.Duration)
	v.Now = func() time.Time { return f.now.Add(*skew) }
	return f, anna, v, report, skew
}

// checkEvery6h runs a failed check of Anna's address every 6 hours from
// start until the overdue alarm or the horizon, asking the witness as the
// client does; reached tells, by check, whether the check reached the
// post office. It returns when the alarm came, 0 for never.
func checkEvery6h(t *testing.T, f *fixture, v *Verifier, address string, report func(*dearpost.SignedHead) dearpost.KTWitnessReport,
	start time.Time, horizon time.Duration, reached func(k int) bool, before func(k int)) time.Duration {
	t.Helper()
	for k := 0; time.Duration(k)*6*time.Hour <= horizon; k++ {
		at := start.Add(time.Duration(k) * 6 * time.Hour)
		publishTo(f, at)
		if before != nil {
			before(k)
		}
		counted := reached(k)
		if counted {
			v.CheckFailed(address)
		}
		for _, w := range toAsk(v, address, counted) {
			if !counted {
				v.CheckFailed(address) // the witness was reached
				counted = true
			}
			if err := witnessSaid(v, address, w, report(nil)); err != nil {
				t.Fatal(err)
			}
			if v.OwnOverdue(address) != nil || !v.AwaitsWitness(address) {
				break
			}
		}
		var a *AlarmError
		if err := v.OwnOverdue(address); errors.As(err, &a) {
			return at.Sub(start)
		}
	}
	return 0
}

// A device clock that ran 40 days ahead for the two checks at which the
// run reached 48 hours, and was then put right, does not keep the alarm
// from the owner until the swapped version is pruned: the point the run
// reached 48 hours and the witness's next ask come back with the clock.
func TestClockAheadForTwoChecks(t *testing.T) {
	f, anna, v, report, skew := hidingOffice(t)
	start := f.now.Add(30 * time.Minute)
	raised := checkEvery6h(t, f, v, anna.address, report, start, 30*24*time.Hour,
		func(int) bool { return true },
		func(k int) {
			*skew = 0
			if k == 5 || k == 6 { // 30 and 36 hours in
				*skew = 40 * 24 * time.Hour
			}
		})
	// The clock counted a day for each of the two 6 hour gaps it skipped
	// ahead: the run reached 48 hours by its count at the check 30 hours
	// in, and the alarm comes at the first check after the clock is right.
	if raised == 0 || raised > 42*time.Hour {
		t.Fatalf("alarm %v after the first failed check (0: none in 30 days)", raised)
	}
}

// One check with the clock 40 days ahead, at which only the witness was
// reached, does not keep the witness from being asked for 40 days, nor
// the run from counting.
func TestClockAheadForOneCheck(t *testing.T) {
	f, anna, v, report, skew := hidingOffice(t)
	start := f.now.Add(30 * time.Minute)
	raised := checkEvery6h(t, f, v, anna.address, report, start, 30*24*time.Hour,
		func(int) bool { return false }, // the office lets nothing through
		func(k int) {
			*skew = 0
			if k == 0 {
				*skew = 40 * 24 * time.Hour
			}
		})
	// With the clock right from the check 6 hours in, the witness is
	// reached about every 30 hours, a day at most counted for each: the
	// alarm comes at the third, 60 hours later.
	if raised == 0 || raised > 6*time.Hour+60*time.Hour {
		t.Fatalf("alarm %v after the first check (0: none in 30 days)", raised)
	}
	if raised < 6*time.Hour+48*time.Hour {
		t.Fatalf("alarm %v after the first check, before a run of 48 hours", raised)
	}
}

// A witness scheduled further ahead than any schedule sets, and a point
// of the run ahead of the clock, are brought back to the clock.
func TestFutureTimesComeBack(t *testing.T) {
	f, anna, v, _, skew := hidingOffice(t)
	*skew = 40 * 24 * time.Hour
	failFor(f, v, anna.address, 50*time.Hour)
	v.WitnessNoReport(anna.address, "w.org")
	ahead := v.st.Own[anna.address]
	if ahead.Due == 0 {
		t.Fatal("no run of 48 hours")
	}
	*skew = 0
	now := uint64(f.now.Unix())
	if ws := toAsk(v, anna.address, true); len(ws) != 1 {
		t.Fatalf("witness asked for 40 days ahead not due: %v", ws)
	}
	if !v.AwaitsWitness(anna.address) {
		t.Fatal("the run's point ahead of the clock awaits no witness")
	}
	v.CheckFailed(anna.address)
	o := v.st.Own[anna.address]
	if o.Due != now || o.FailSince != now || o.Tried != now || o.Run != ahead.Run {
		t.Fatalf("after the clock came back: %+v, ahead %+v", o, ahead)
	}
}

// A state saved before runs kept their length keeps its run: the time
// from its first failed check to its last, which had no gap longer than
// RunBreak in it.
func TestOldRunState(t *testing.T) {
	f, anna, v, _ := monitored(t)
	report := witnessed(t, f, v)
	failFor(f, v, anna.address, 47*time.Hour)
	data, err := v.Export()
	if err != nil {
		t.Fatal(err)
	}
	// The same state as the earlier layout saved it: no run, due,
	// witness schedule or format; a time to ask the witnesses instead.
	var st map[string]any
	if err := dearpost.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	delete(st, "format")
	o := v.st.Own[anna.address]
	type oldOwn struct {
		OK        uint64         `cbor:"ok"`
		Tried     uint64         `cbor:"tried,omitempty"`
		FailSince uint64         `cbor:"fail_since,omitempty"`
		WitnessAt uint64         `cbor:"witness_at,omitempty"`
		Check     *OwnCheckpoint `cbor:"check,omitempty"`
	}
	st["own"] = map[string]oldOwn{anna.address: {OK: o.OK, Tried: o.Tried, FailSince: o.FailSince, WitnessAt: o.Tried + 3600, Check: o.Check}}
	old, err := dearpost.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	nv := f.verifier()
	if err := nv.Import(old); err != nil {
		t.Fatal(err)
	}
	nv.Policy = v.Policy
	got := nv.st.Own[anna.address]
	if got.Run != uint64(47*3600) || got.Due != 0 || nv.st.Format != stateFormat {
		t.Fatalf("old run loaded as %+v, format %d", got, nv.st.Format)
	}
	// The device watched the address since its first recorded check, and
	// a later call to watch it does not move that: the notice still counts
	// from the last passed check.
	if got.Watched != o.OK {
		t.Fatalf("old state watched since %d, want %d", got.Watched, o.OK)
	}
	pv := NewVerifier()
	pv.Now = func() time.Time { return time.Unix(int64(o.OK), 0).Add(UncheckedNotice + time.Hour) }
	if err := pv.Import(old); err != nil {
		t.Fatal(err)
	}
	pv.WatchOwn(anna.address)
	if d := pv.Unchecked(anna.address); d != UncheckedNotice+time.Hour {
		t.Fatalf("notice %v a week and an hour after the last passed check of an old state", d)
	}
	nv.Policy = v.Policy
	f.tick()
	nv.CheckFailed(anna.address)
	if ws := toAsk(nv, anna.address, true); len(ws) != 1 {
		t.Fatalf("48 hours into the loaded run, witnesses to ask: %v", ws)
	}
	if err := witnessSaid(nv, anna.address, "w.org", report(nil)); err != nil {
		t.Fatal(err)
	}
	var a *AlarmError
	if err := nv.OwnOverdue(anna.address); !errors.As(err, &a) {
		t.Fatalf("no alarm 48 hours into the loaded run: %v", err)
	}
	// A run already 48 hours long when saved is due at once.
	o.Run, o.Due = 0, 0
	o.Tried = o.FailSince + uint64(50*3600)
	st["own"] = map[string]oldOwn{anna.address: {OK: o.OK, Tried: o.Tried, FailSince: o.FailSince, Check: o.Check}}
	if old, err = dearpost.Marshal(st); err != nil {
		t.Fatal(err)
	}
	if err := nv.Import(old); err != nil {
		t.Fatal(err)
	}
	if got := nv.st.Own[anna.address]; got.Run != uint64(50*3600) || got.Due != o.FailSince+uint64(48*3600) {
		t.Fatalf("old run of 50 hours loaded as %+v", got)
	}
	// A state in the current layout is loaded as it is.
	cur, err := nv.Export()
	if err != nil {
		t.Fatal(err)
	}
	if err := nv.Import(cur); err != nil {
		t.Fatal(err)
	}
	if got2 := nv.st.Own[anna.address]; got2.Run != uint64(50*3600) {
		t.Fatalf("current state reloaded as %+v", got2)
	}
}

// The owner is told quietly when no check of the address has passed for
// UncheckedNotice: failed checks do not reset the count, a passed one
// does, and a device that never passed one counts from when it began to
// watch the address.
func TestUnchecked(t *testing.T) {
	f, anna, v, owner := monitored(t)
	passed := f.now
	f.now = passed.Add(UncheckedNotice - time.Hour)
	if d := v.Unchecked(anna.address); d != 0 {
		t.Fatalf("notice %v before %v", d, UncheckedNotice)
	}
	v.CheckFailed(anna.address)
	f.now = passed.Add(UncheckedNotice + 2*24*time.Hour)
	v.CheckFailed(anna.address)
	if d := v.Unchecked(anna.address); d != f.now.Sub(passed) {
		t.Fatalf("notice %v, want %v", d, f.now.Sub(passed))
	}
	f.log.close()
	if _, err := v.VerifyHistory(owner, v.MonitorSince(anna.address), f.log.history(anna.address, v.MonitorSince(anna.address))); err != nil {
		t.Fatal(err)
	}
	if d := v.Unchecked(anna.address); d != 0 {
		t.Fatalf("notice %v after a passed check", d)
	}
	// A passed check recorded while the clock ran 30 days ahead counts
	// from the first check after the clock is right again, not from 30
	// days on. Reading the notice changes nothing.
	o := v.st.Own[anna.address]
	o.OK = uint64(f.now.Add(30 * 24 * time.Hour).Unix())
	v.st.Own[anna.address] = o
	if d := v.Unchecked(anna.address); d != 0 || v.st.Own[anna.address].OK != o.OK {
		t.Fatalf("notice %v right after a check passed ahead of the clock; ok %d, was %d", d, v.st.Own[anna.address].OK, o.OK)
	}
	v.CheckFailed(anna.address)
	f.now = f.now.Add(UncheckedNotice)
	if d := v.Unchecked(anna.address); d != UncheckedNotice {
		t.Fatalf("notice %v a week after the first check with the clock right, want %v", d, UncheckedNotice)
	}

	// Never checked: counted from when the device began to watch.
	w := f.verifier()
	w.WatchOwn("bob@example.org")
	f.now = f.now.Add(UncheckedNotice)
	if d := w.Unchecked("bob@example.org"); d != UncheckedNotice {
		t.Fatalf("never checked: notice %v", d)
	}
	if d := w.Unchecked("carol@example.org"); d != 0 {
		t.Fatalf("not an own address: notice %v", d)
	}
}

// A device clock that is behind for a moment, in a real outage of 48
// hours or more, records nothing: once it is right again, the next failed
// check raises no alarm on a head older than the run (section 16.8).
func TestClockBehindInOutage(t *testing.T) {
	for _, how := range []string{"failed check", "witnesses", "unchecked"} {
		t.Run(how, func(t *testing.T) {
			f, anna, v, _ := monitored(t)
			report := witnessed(t, f, v)
			var skew time.Duration
			v.Now = func() time.Time { return f.now.Add(skew) }
			stall := f.log.head() // the log stops publishing here
			start := f.now
			for k := 1; k <= 16; k++ { // 4 days of failures every 6 hours
				f.now = start.Add(time.Duration(k) * 6 * time.Hour)
				v.CheckFailed(anna.address)
				if len(toAsk(v, anna.address, true)) > 0 {
					if err := witnessSaid(v, anna.address, "w.org", report(&stall)); err != nil {
						t.Fatal(err)
					}
				}
				if err := v.OwnOverdue(anna.address); err != nil {
					t.Fatalf("alarm in a real outage: %v", err)
				}
			}
			before := v.st.Own[anna.address]
			if before.Due == 0 {
				t.Fatal("no run of 48 hours after 4 days of failures")
			}
			skew = -10 * 24 * time.Hour
			switch how {
			case "failed check":
				v.CheckFailed(anna.address)
			case "witnesses":
				v.NoteAnswer("example.org")
				if ws := toAsk(v, anna.address, false); len(ws) != 0 {
					t.Fatalf("witnesses asked with the clock behind: %v", ws)
				}
			case "unchecked":
				if d := v.Unchecked(anna.address); d != 0 {
					t.Fatalf("notice %v with the clock behind", d)
				}
			}
			if err := v.OwnOverdue(anna.address); err != nil {
				t.Fatalf("alarm with the clock behind: %v", err)
			}
			if got := v.st.Own[anna.address]; !reflect.DeepEqual(got, before) {
				t.Fatalf("the clock behind changed the state: %+v, was %+v", got, before)
			}
			skew = 0
			f.now = f.now.Add(6 * time.Hour)
			v.CheckFailed(anna.address) // the outage goes on
			if err := v.OwnOverdue(anna.address); err != nil {
				t.Fatalf("false alarm once the clock is right: %v", err)
			}
		})
	}
}

// A device clock 30 days behind for 3 days, against an honest post office
// whose answers the device refuses for it, counts none of those failed
// checks; once the clock is right, a single transient failure raises no
// alarm (section 16.8).
func TestClockBehindThenTransient(t *testing.T) {
	f, anna, v, _ := monitored(t)
	witnessed(t, f, v)
	var skew time.Duration
	v.Now = func() time.Time { return f.now.Add(skew) }
	if _, err := v.CheckSeen(f.log.head().Seen()); err != nil {
		t.Fatal(err)
	}
	skew = -30 * 24 * time.Hour
	start := f.now
	for k := 1; k <= 12; k++ {
		f.now = start.Add(time.Duration(k) * 6 * time.Hour)
		f.log.close()
		v.CheckFailed(anna.address)
		if err := v.OwnOverdue(anna.address); err != nil {
			t.Fatalf("alarm while the clock is behind: %v", err)
		}
		if o := v.st.Own[anna.address]; o.FailSince != 0 || o.Tried > uint64(start.Unix()) {
			t.Fatalf("a check with the clock behind was counted: %+v", o)
		}
	}
	skew = 0
	f.now = f.now.Add(6 * time.Hour)
	v.CheckFailed(anna.address)
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("one transient failure after the clock was behind: %v", err)
	}
}

// Reading the notice with the clock a year behind changes nothing, and
// shows nothing; once the clock is right and a check passes, there is no
// notice (section 16.8).
func TestUncheckedClockBehind(t *testing.T) {
	f, anna, v, owner := monitored(t)
	var skew time.Duration
	v.Now = func() time.Time { return f.now.Add(skew) }
	f.now = f.now.Add(time.Hour)
	before := v.st.Own[anna.address]
	skew = -365 * 24 * time.Hour // a clock reset after the battery ran out
	if d := v.Unchecked(anna.address); d != 0 {
		t.Fatalf("notice %v with the clock a year behind", d)
	}
	if got := v.st.Own[anna.address]; !reflect.DeepEqual(got, before) {
		t.Fatalf("reading the notice changed the state: %+v, was %+v", got, before)
	}
	skew = 0
	if d := v.Unchecked(anna.address); d != 0 {
		t.Fatalf("notice %v an hour after a passed check", d)
	}
	f.log.close()
	if _, err := v.VerifyHistory(owner, v.MonitorSince(anna.address), f.log.history(anna.address, v.MonitorSince(anna.address))); err != nil {
		t.Fatal(err)
	}
	if d := v.Unchecked(anna.address); d != 0 {
		t.Fatalf("notice %v after a passed check", d)
	}
}

// A head a log signed far ahead, while the device clock ran ahead, does
// not make the device take its right clock for one behind unless the
// witnesses vouch for its time: a letter's head has no cosignatures
// (section 16.8).
func TestClockFloorNeedsWitnesses(t *testing.T) {
	f, anna, v, _ := monitored(t)
	witnessed(t, f, v)
	var skew time.Duration
	v.Now = func() time.Time { return f.now.Add(skew) }
	skew = 40 * 24 * time.Hour
	ahead := signedAt(t, f, f.now.Add(skew))
	if _, err := v.CheckSeen(ahead.Seen()); err != nil && !errors.Is(err, ErrIgnored) {
		var a *AlarmError
		if !errors.As(err, &a) {
			t.Fatal(err)
		}
	}
	if ht := v.st.HeadTimes[f.log.id()]; ht >= ahead.Head.Time {
		t.Fatalf("a head without cosignatures from %v ahead set the floor", skew)
	}
	skew = 0
	f.now = f.now.Add(time.Hour)
	v.CheckFailed(anna.address)
	if o := v.st.Own[anna.address]; o.FailSince != uint64(f.now.Unix()) {
		t.Fatalf("a check with the clock right was not counted: %+v", o)
	}
}

// signedAt signs a head of the fixture's log with time at, as a witness
// that cosigned up to at holds it.
func signedAt(t *testing.T, f *fixture, at time.Time) dearpost.SignedHead {
	t.Helper()
	h := f.log.head()
	base := h.Head.Time
	h.Head.Time = uint64(at.Unix())
	if h.Head.Time > base {
		h.Head.Epoch += (h.Head.Time - base) / 3600
	}
	h.Cosigs = []dearpost.Cosignature{}
	if err := h.Sign(f.key); err != nil {
		t.Fatal(err)
	}
	return h
}

// A device clock a few minutes behind the newest vouched head, within the
// skew allowed, counts its checks, and stores their times as the head's,
// never below it (section 16.8).
func TestClockJustBehindHead(t *testing.T) {
	f, anna, v, _ := monitored(t)
	floor := v.st.HeadTimes[f.log.id()]
	if floor == 0 {
		t.Fatal("the passed check recorded no head time")
	}
	v.Now = func() time.Time { return time.Unix(int64(floor), 0).Add(-3 * time.Minute) }
	v.CheckFailed(anna.address)
	if o := v.st.Own[anna.address]; o.FailSince != floor || o.Tried != floor {
		t.Fatalf("a check 3 minutes behind the head: %+v, head at %d", o, floor)
	}
	v.Now = func() time.Time { return time.Unix(int64(floor), 0).Add(-6 * time.Minute) }
	before := v.st.Own[anna.address]
	v.CheckFailed(anna.address)
	if o := v.st.Own[anna.address]; !reflect.DeepEqual(o, before) {
		t.Fatalf("a check 6 minutes behind the head was recorded: %+v", o)
	}
}

// A real outage: the log stopped at the head the witness reports. A
// device clock behind real time by about as much as the outage lasted
// reads just below that head, within the 5 minutes the floor tolerates:
// the clock is not taken for one behind, and the point the run reached 48
// hours comes back to the head (ownNow). The head is at that point, not
// after it, so it shows nothing more and raises no alarm, then or once
// the clock is right.
func TestClockAtFloorInOutage(t *testing.T) {
	for _, off := range []time.Duration{-time.Minute, -4 * time.Minute, 0, time.Minute, -6 * time.Minute} {
		f, anna, v, _ := monitored(t)
		report := witnessed(t, f, v)
		var skew time.Duration
		v.Now = func() time.Time { return f.now.Add(skew) }
		stall := f.log.head() // the log stops publishing here
		start := f.now
		for k := 1; k <= 16; k++ { // 4 days of 503 every 6 hours
			f.now = start.Add(time.Duration(k) * 6 * time.Hour)
			v.CheckFailed(anna.address)
			if len(toAsk(v, anna.address, true)) > 0 {
				if err := witnessSaid(v, anna.address, "w.org", report(&stall)); err != nil {
					t.Fatal(err)
				}
			}
			if err := v.OwnOverdue(anna.address); err != nil {
				t.Fatalf("alarm in a real outage: %v", err)
			}
		}
		skew = time.Unix(int64(stall.Head.Time), 0).Add(off).Sub(f.now)
		v.CheckFailed(anna.address)
		if err := v.OwnOverdue(anna.address); err != nil {
			t.Errorf("clock %v off the stalled head: alarm %v", off, err)
		}
		skew = 0
		f.now = f.now.Add(6 * time.Hour)
		v.CheckFailed(anna.address)
		if err := v.OwnOverdue(anna.address); err != nil {
			t.Errorf("clock %v off the stalled head, then right: alarm %v", off, err)
		}
		// The log publishing again past that point raises it.
		publishTo(f, f.now)
		if _, err := v.CheckSeen(f.log.head().Seen()); err != nil {
			t.Fatal(err)
		}
		if err := witnessSaid(v, anna.address, "w.org", report(nil)); err != nil {
			t.Fatal(err)
		}
		var a *AlarmError
		if err := v.OwnOverdue(anna.address); !errors.As(err, &a) {
			t.Errorf("clock %v off the stalled head: no alarm once the log publishes again: %v", off, err)
		}
	}
}

// A device that began to watch an address while its clock ran 40 days
// ahead, and whose checks then stop running, still gets the unchecked
// notice a week later: the app watches the address before it asks for
// the notice (client.Unchecked), and that brings the watch time back once
// a head the witnesses vouch for shows the clock is not behind. A check
// cannot pass with the clock that far ahead, so the time of the last
// passed check cannot be left ahead by more than a fresh head allows.
func TestUncheckedAfterClockAhead(t *testing.T) {
	f, anna, v, owner := monitored(t)
	report := witnessed(t, f, v)
	if err := witnessSaid(v, anna.address, "w.org", report(nil)); err != nil {
		t.Fatal(err)
	}
	var skew time.Duration
	v.Now = func() time.Time { return f.now.Add(skew) }
	o := v.st.Own[anna.address]
	o.OK, o.Watched, o.Check = 0, 0, nil // an address the device has not checked yet
	v.st.Own[anna.address] = o
	skew = 40 * 24 * time.Hour
	v.WatchOwn(anna.address)
	publishTo(f, f.now.Add(time.Hour))
	if _, err := v.VerifyHistory(owner, 0, f.log.history(anna.address, 0)); err == nil {
		t.Fatal("a check passed with the clock 40 days ahead")
	}
	if got := v.st.Own[anna.address].OK; got != 0 {
		t.Fatalf("a failed check left the last passed check at %v", got)
	}
	skew = 0
	start := f.now
	first := time.Duration(0)
	for day := 1; day <= 60 && first == 0; day++ {
		f.now = start.Add(time.Duration(day) * 24 * time.Hour)
		v.WatchOwn(anna.address)
		if v.Unchecked(anna.address) > 0 {
			first = f.now.Sub(start)
		}
	}
	if first == 0 || first > UncheckedNotice+24*time.Hour {
		t.Fatalf("watched with the clock 40 days ahead: the notice came after %v (0: never)", first)
	}
	// Without a head that shows the clock is not behind, the watch time
	// stays as it was: the device cannot tell a clock that ran ahead
	// from one that is behind now.
	nv := NewVerifier()
	nv.Now = func() time.Time { return f.now.Add(40 * 24 * time.Hour) }
	nv.WatchOwn(anna.address)
	watched := nv.st.Own[anna.address].Watched
	nv.Now = func() time.Time { return f.now }
	nv.WatchOwn(anna.address)
	if got := nv.st.Own[anna.address].Watched; got != watched {
		t.Fatalf("without a head, the watch time moved from %d to %d", watched, got)
	}
}
