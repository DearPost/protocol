package kt

import (
	"errors"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Runs of failed checks of an own address (section 16.8).

// witnessed sets a policy with one witness, w.org, and returns a function
// that makes its report with the log's current head, or the head given.
func witnessed(t *testing.T, f *fixture, v *Verifier) func(head *dearpost.SignedHead) dearpost.KTWitnessReport {
	t.Helper()
	wk, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	v.Policy = func(string) Policy {
		return Policy{Witnesses: WitnessPolicy{Keys: map[string]dearpost.HybridPublicKey{"w.org": wk.Public()}, Quorum: 1}}
	}
	return func(head *dearpost.SignedHead) dearpost.KTWitnessReport {
		if head == nil {
			h := f.log.head()
			head = &h
		}
		rep := dearpost.KTWitnessReport{Witness: "w.org", Log: f.log.name, Time: uint64(f.now.Unix()), Head: head,
			Restarts: []dearpost.KTRestart{}, Evidence: []dearpost.KTEvidence{}}
		if err := rep.Sign(wk); err != nil {
			t.Fatal(err)
		}
		return rep
	}
}

// publishTo moves the clock to at, the log closing an epoch every hour
// since its last head, then one an hour before at and one at at. It
// returns the newest head and the one an hour older, as a letter or a
// witness an epoch behind carries it.
func publishTo(f *fixture, at time.Time) (newest, hourAgo dearpost.SignedHead) {
	for {
		next := time.Unix(int64(f.log.head().Head.Time), 0).Add(time.Hour)
		if !next.Before(at.Add(-time.Hour)) {
			break
		}
		f.now = next
		f.log.close()
	}
	f.now = at.Add(-time.Hour)
	f.log.close()
	hourAgo = f.log.head()
	f.now = at
	f.log.close()
	return f.log.head(), hourAgo
}

// A device whose checks run about once a day, a little more than RunBreak
// apart (late timers, a phone that schedules background work as it
// likes, or an office that controls the pushes that wake it), raises the
// overdue alarm against an office that refuses its history while the
// log keeps publishing. The office swapped Anna's identity for an hour,
// as Bob's first lookup got it, and keeps her from checking until it may
// drop that version. Every gap counts, at most RunBreak, and none ends the
// run: the alarm comes at the third failed check, once a letter or a
// witness carries a head from after the point the run reached 48 hours.
func TestDailyChecksRaiseOverdue(t *testing.T) {
	for _, tc := range []struct {
		name string
		gap  time.Duration
		lag  bool // heads an hour old, as letters and witnesses may carry them
		want int  // the failed check that raises the alarm
	}{
		{"24h and a second", 24*time.Hour + time.Second, false, 3},
		{"25h", 25 * time.Hour, false, 3},
		{"30h", 30 * time.Hour, false, 3},
		{"36h", 36 * time.Hour, false, 3},
		{"25h, heads an hour old", 25 * time.Hour, true, 3},
		{"36h, heads an hour old", 36 * time.Hour, true, 3},
		// The run reaches 48 hours 10 minutes before the third check:
		// a head an hour old shows nothing yet, and the next check, a day
		// later, has one from after that point.
		{"24h10m, heads an hour old", 24*time.Hour + 10*time.Minute, true, 4},
	} {
		for _, source := range []string{"letters", "witnesses"} {
			t.Run(tc.name+", "+source, func(t *testing.T) {
				f, anna, v, _ := monitored(t)
				report := witnessed(t, f, v)
				f.log.put(rebind(t, anna, f.now)) // version 2: another identity
				anna.version++
				f.tick()
				f.log.put(anna.next(t)) // version 3: Anna's identity again
				f.tick()
				start := f.now.Add(30 * time.Minute)
				raised, asked := 0, 0
				for check := 1; check <= 31 && raised == 0; check++ {
					newest, hourAgo := publishTo(f, start.Add(time.Duration(check-1)*tc.gap))
					head := newest
					if tc.lag {
						head = hourAgo
					}
					// The office refuses this device's history.
					v.CheckFailed(anna.address)
					if source == "letters" {
						if _, err := v.CheckSeen(head.Seen()); err != nil && !errors.Is(err, ErrStaleHead) {
							t.Fatal(err)
						}
					} else if ws := toAsk(v, anna.address, true); len(ws) > 0 {
						asked++
						if err := witnessSaid(v, anna.address, "w.org", report(&head)); err != nil {
							t.Fatal(err)
						}
					}
					var a *AlarmError
					if err := v.OwnOverdue(anna.address); errors.As(err, &a) {
						raised = check
					}
				}
				if raised != tc.want {
					t.Fatalf("checks %v apart: the overdue alarm came at failed check %d (0: never), want %d; witnesses asked %d times",
						tc.gap, raised, tc.want, asked)
				}
				if source == "witnesses" && asked != tc.want-2 {
					t.Fatalf("witnesses asked %d times, want %d", asked, tc.want-2)
				}
			})
		}
	}
}

// A device that failed one check and was then switched off for days adds
// at most RunBreak for the gap: back online, its first failure neither
// asks the witnesses nor raises the alarm, and the alarm comes only when
// its failures since have made up the rest of the 48 hours.
func TestSwitchedOffAfterOneFailure(t *testing.T) {
	f, anna, v, _ := monitored(t)
	report := witnessed(t, f, v)
	v.CheckFailed(anna.address) // one transient failure
	for i := 0; i < 5*24; i++ { // switched off for five days
		f.tick()
	}
	back := f.now
	v.CheckFailed(anna.address)
	if ws := toAsk(v, anna.address, true); len(ws) != 0 {
		t.Fatalf("the first failure after five days off asks witnesses %v", ws)
	}
	if _, err := v.CheckSeen(f.log.head().Seen()); err != nil {
		t.Fatal(err)
	}
	if err := v.OwnOverdue(anna.address); err != nil {
		t.Fatalf("overdue on the first failure after five days off: %v", err)
	}
	// Retries every 6 hours: the run reaches 48 hours a day after the
	// device came back.
	for f.now.Sub(back) < OwnCheckOverdue-RunBreak {
		for i := 0; i < 6; i++ {
			f.tick()
		}
		v.CheckFailed(anna.address)
		if ws := toAsk(v, anna.address, true); len(ws) > 0 {
			if err := witnessSaid(v, anna.address, "w.org", report(nil)); err != nil {
				t.Fatal(err)
			}
		}
		err := v.OwnOverdue(anna.address)
		var a *AlarmError
		switch done := f.now.Sub(back) >= OwnCheckOverdue-RunBreak; {
		case done && !errors.As(err, &a):
			t.Fatalf("no alarm %v after coming back: %v", f.now.Sub(back), err)
		case !done && err != nil:
			t.Fatalf("alarm %v after coming back: %v", f.now.Sub(back), err)
		}
	}
}

// The run's length and the point it reaches 48 hours, for the gaps a
// device may leave between checks.
func TestRunLength(t *testing.T) {
	h := time.Hour
	for _, tc := range []struct {
		name string
		gaps []time.Duration // between failed checks, after the first
		run  time.Duration
		due  time.Duration // from the first failed check; 0: not yet
	}{
		{"hourly", repeat(h, 48), 48 * h, 48 * h},
		{"six-hourly", repeat(6*h, 9), 54 * h, 48 * h},
		{"daily", []time.Duration{24 * h, 24 * h}, 48 * h, 48 * h},
		{"a day and an hour", []time.Duration{25 * h, 25 * h}, 48 * h, 25*h + 24*h},
		{"a long gap counts a day", []time.Duration{6 * h, 100 * h, 6 * h, 6 * h, 6 * h}, 48 * h, 6*h + 100*h + 18*h},
		{"short of it", []time.Duration{100 * h, 23 * h}, 47 * h, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, anna, v, _ := monitored(t)
			v.CheckFailed(anna.address)
			first := f.now
			for _, g := range tc.gaps {
				f.now = f.now.Add(g)
				v.CheckFailed(anna.address)
			}
			o := v.st.Own[anna.address]
			if got := time.Duration(o.Run) * time.Second; got != tc.run {
				t.Fatalf("run %v, want %v", got, tc.run)
			}
			var due time.Duration
			if o.Due != 0 {
				due = time.Unix(int64(o.Due), 0).Sub(first)
			}
			if due != tc.due {
				t.Fatalf("due %v after the first failure, want %v", due, tc.due)
			}
			if o.FailSince != uint64(first.Unix()) {
				t.Fatal("the run's first failure moved")
			}
		})
	}
	// A check that passes ends the run.
	f, anna, v, owner := monitored(t)
	witnessed(t, f, v)
	failFor(f, v, anna.address, OwnCheckOverdue)
	v.WitnessNoReport(anna.address, "w.org")
	v.Policy = func(string) Policy { return Policy{} }
	if _, err := v.VerifyHistory(owner, v.MonitorSince(anna.address), f.log.history(anna.address, v.MonitorSince(anna.address))); err != nil {
		t.Fatal(err)
	}
	if o := v.st.Own[anna.address]; o.FailSince != 0 || o.Run != 0 || o.Due != 0 || o.WitnessNext != nil {
		t.Fatalf("a passed check left the run: %+v", o)
	}
}

func repeat(d time.Duration, n int) []time.Duration {
	out := make([]time.Duration, n)
	for i := range out {
		out[i] = d
	}
	return out
}

// A check that reached no host does not count, so the device asks the
// witnesses to tell no network from an office that does not answer it:
// at most once a day per witness, run or no run. A witness that answers
// without a report, such as 404 for a log it does not know, is asked a
// day later at the earliest; one that did not answer at all is asked
// again at the next check.
func TestWitnessesAskedForTheNetwork(t *testing.T) {
	f, anna, v, _ := monitored(t)
	wk, _ := dearpost.NewSigningKey()
	xk, _ := dearpost.NewSigningKey()
	v.Policy = func(string) Policy {
		return Policy{Witnesses: WitnessPolicy{Keys: map[string]dearpost.HybridPublicKey{"w.org": wk.Public(), "x.org": xk.Public()}, Quorum: 1}}
	}
	if ws := toAsk(v, anna.address, true); ws != nil {
		t.Fatalf("witnesses asked without a run: %v", ws)
	}
	ws := toAsk(v, anna.address, false)
	if len(ws) != 2 {
		t.Fatalf("witnesses to ask for the network: %v", ws)
	}
	// No witness answered: the device has no network, and asks again at
	// its next check.
	f.tick()
	if ws := toAsk(v, anna.address, false); len(ws) != 2 {
		t.Fatalf("after no answer: %v", ws)
	}
	// x.org answers 404: it is left alone for a day; w.org, which did not
	// answer, is still asked.
	v.WitnessNoReport(anna.address, "x.org")
	f.tick()
	if ws := toAsk(v, anna.address, false); len(ws) != 1 || ws[0] != "w.org" {
		t.Fatalf("after x.org refused: %v", ws)
	}
	h := f.log.head()
	rep := dearpost.KTWitnessReport{Witness: "w.org", Log: f.log.name, Time: uint64(f.now.Unix()), Head: &h,
		Restarts: []dearpost.KTRestart{}, Evidence: []dearpost.KTEvidence{}}
	if err := rep.Sign(wk); err != nil {
		t.Fatal(err)
	}
	if err := v.CheckWitnessReport(anna.address, "w.org", rep); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 23; i++ {
		f.tick()
		if ws := toAsk(v, anna.address, false); ws != nil {
			t.Fatalf("asked again %d hours after both answered: %v", i+1, ws)
		}
	}
	f.now = f.now.Add(witnessEvery + witnessJitter)
	if ws := toAsk(v, anna.address, false); len(ws) != 2 {
		t.Fatalf("a day later: %v", ws)
	}
	// The schedule keeps only witnesses the policy lists.
	v.WitnessNoReport(anna.address, "y.org")
	if _, ok := v.st.Own[anna.address].WitnessNext["y.org"]; ok {
		t.Fatal("kept a witness the policy does not list")
	}
}
