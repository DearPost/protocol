package kt

import (
	"errors"
	"testing"
	"time"
)

// The unverified alarm (section 16.8): checks of an own address that keep
// failing while the device reaches hosts raise it after OwnUnverified,
// whatever the witnesses answer.

// unverifiedOf returns the unverified alarm of an address, nil if none.
func unverifiedOf(t *testing.T, v *Verifier, address string) *UnverifiedError {
	t.Helper()
	err := v.OwnUnverified(address)
	if err == nil {
		return nil
	}
	var u *UnverifiedError
	if !errors.As(err, &u) {
		t.Fatalf("unverified: %v", err)
	}
	return u
}

// Failed checks every 6 hours that reach a host, with witnesses that never
// answer, raise the unverified alarm once they have failed for three
// weeks, and not before; no overdue alarm, as nothing showed the log kept
// publishing. A passed check ends it.
func TestUnverifiedAfterThreeWeeks(t *testing.T) {
	f, anna, v, owner := monitored(t)
	passed := f.now
	f.now = f.now.Add(6 * time.Hour)
	first := f.now
	for f.now.Sub(first) < OwnUnverified {
		v.CheckFailed(anna.address)
		if u := unverifiedOf(t, v, anna.address); u != nil {
			t.Fatalf("unverified alarm %v after %v of failures", u, f.now.Sub(first))
		}
		f.now = f.now.Add(6 * time.Hour)
	}
	v.CheckFailed(anna.address)
	u := unverifiedOf(t, v, anna.address)
	if u == nil || u.Address != anna.address || !u.Since.Equal(passed.Truncate(time.Second).UTC()) || u.For < OwnUnverified {
		t.Fatalf("after %v of failures: %+v", f.now.Sub(first), u)
	}
	var a *AlarmError
	if err := v.OwnOverdue(anna.address); errors.As(err, &a) {
		t.Fatalf("overdue alarm with nothing showing the log published: %v", err)
	}
	// It stays raised until a check passes, across a restart.
	data, err := v.Export()
	if err != nil {
		t.Fatal(err)
	}
	nv := NewVerifier()
	if err := nv.Import(data); err != nil {
		t.Fatal(err)
	}
	nv.Now, nv.Policy = v.Now, v.Policy
	if unverifiedOf(t, nv, anna.address) == nil {
		t.Fatal("the alarm did not survive a restart")
	}
	publishTo(f, f.now)
	if _, err := nv.VerifyHistory(owner, nv.MonitorSince(anna.address), f.log.history(anna.address, nv.MonitorSince(anna.address))); err != nil {
		t.Fatal(err)
	}
	if u := unverifiedOf(t, nv, anna.address); u != nil {
		t.Fatalf("alarm after a passed check: %v", u)
	}
}

// Checks the device stopped before their requests timed out count too,
// so long as they reached a host; checks that reached none do not.
func TestUnverifiedStoppedChecks(t *testing.T) {
	f, anna, v, _ := monitored(t)
	first := f.now.Add(24 * time.Hour)
	for k := 0; time.Duration(k)*24*time.Hour <= OwnUnverified; k++ {
		f.now = first.Add(time.Duration(k) * 24 * time.Hour)
		v.CheckStopped(anna.address)
	}
	if v.OwnOverdue(anna.address) != nil || unverifiedOf(t, v, anna.address) == nil {
		t.Fatalf("stopped checks for three weeks: overdue %v, unverified %v", v.OwnOverdue(anna.address), v.OwnUnverified(anna.address))
	}
}

// A device switched off, or without a network, for long adds a week at
// most for the gap: a device away for a month whose first check back
// fails raises nothing. One that keeps failing each time it comes back
// raises the alarm once the weeks add up: its keys could not be verified
// all that time.
func TestUnverifiedGapsCountAWeek(t *testing.T) {
	f, anna, v, _ := monitored(t)
	for range 2 {
		v.CheckFailed(anna.address)
		f.now = f.now.Add(30 * 24 * time.Hour)
	}
	v.CheckFailed(anna.address)
	if got := v.st.Own[anna.address].Unverified; got != uint64(2*UnverifiedBreak/time.Second) {
		t.Fatalf("two gaps of a month counted %v", time.Duration(got)*time.Second)
	}
	if u := unverifiedOf(t, v, anna.address); u != nil {
		t.Fatalf("alarm after two months away with a check now and then: %v", u)
	}
	f.now = f.now.Add(6*24*time.Hour + 23*time.Hour)
	v.CheckFailed(anna.address)
	if u := unverifiedOf(t, v, anna.address); u != nil {
		t.Fatalf("alarm before three weeks counted: %v", u)
	}
	f.now = f.now.Add(time.Hour)
	v.CheckFailed(anna.address)
	if unverifiedOf(t, v, anna.address) == nil {
		t.Fatal("no alarm after three weeks counted")
	}
}

// A clock behind the newest head the witnesses vouch for records nothing
// toward the unverified alarm and raises none; a clock that ran ahead has
// its times brought back, so it cannot hold the alarm off.
func TestUnverifiedClock(t *testing.T) {
	f, anna, v, report, skew := hidingOffice(t)
	start := f.now
	publishTo(f, f.now.Add(time.Hour))
	if err := witnessSaid(v, anna.address, "w.org", report(nil)); err != nil {
		t.Fatal(err)
	}
	// A year behind for three weeks of checks: nothing.
	*skew = -365 * 24 * time.Hour
	for k := 1; k <= 4*22; k++ {
		f.now = start.Add(time.Duration(k) * 6 * time.Hour)
		v.CheckFailed(anna.address)
		v.CheckStopped(anna.address)
	}
	if o := v.st.Own[anna.address]; o.Unverified != 0 || o.Reached != 0 {
		t.Fatalf("a clock behind recorded %+v", o)
	}
	if u := unverifiedOf(t, v, anna.address); u != nil {
		t.Fatalf("alarm with the clock behind: %v", u)
	}
	// Forty days ahead for a day, then right: what the clock counted
	// ahead is taken back, and the stretch goes on from the first check
	// with the clock right again.
	*skew = 40 * 24 * time.Hour
	for range 4 {
		f.now = f.now.Add(6 * time.Hour)
		v.CheckFailed(anna.address)
	}
	*skew = 0
	right := f.now
	for unverifiedOf(t, v, anna.address) == nil {
		f.now = f.now.Add(6 * time.Hour)
		v.CheckFailed(anna.address)
		if f.now.Sub(right) > OwnUnverified+24*time.Hour {
			t.Fatalf("no alarm %v after the clock was put right", f.now.Sub(right))
		}
	}
	if d := f.now.Sub(right); d < OwnUnverified || d > OwnUnverified+6*time.Hour {
		t.Fatalf("alarm %v after the clock was put right", d)
	}
}

// A clock that runs ahead now and then counts no time that did not pass:
// a device whose checks fail for a week, every other one with the clock
// forty days ahead, raises no unverified alarm. The time between such
// checks is not known, so the week may count for nothing; once the clock
// stays right, the alarm comes after three weeks of failed checks.
func TestUnverifiedClockAheadAtTimes(t *testing.T) {
	f, anna, v, report, skew := hidingOffice(t)
	publishTo(f, f.now.Add(time.Hour))
	if err := witnessSaid(v, anna.address, "w.org", report(nil)); err != nil {
		t.Fatal(err)
	}
	start := f.now
	for k := 1; k <= 7; k++ {
		f.now = start.Add(time.Duration(k) * 24 * time.Hour)
		*skew = 0
		if k%2 == 0 {
			*skew = 40 * 24 * time.Hour
		}
		v.CheckFailed(anna.address)
		if u := unverifiedOf(t, v, anna.address); u != nil {
			t.Fatalf("day %d: %v", k, u)
		}
	}
	*skew = 0
	right := f.now
	for unverifiedOf(t, v, anna.address) == nil {
		f.now = f.now.Add(24 * time.Hour)
		v.CheckFailed(anna.address)
		if f.now.Sub(right) > OwnUnverified {
			t.Fatalf("no alarm %v after the clock stayed right", f.now.Sub(right))
		}
	}
	if d := f.now.Sub(right); d != OwnUnverified {
		t.Fatalf("alarm %v after the clock stayed right, %v after the checks began to fail", d, f.now.Sub(start))
	}
}

// The witnesses' answers do not hold the unverified alarm off: a witness
// that answers 404 every time, or reports an old head, changes nothing.
func TestUnverifiedWhateverWitnessesSay(t *testing.T) {
	f, anna, v, report, _ := hidingOffice(t)
	stale := f.log.head()
	start := f.now
	for k := 1; ; k++ {
		f.now = start.Add(time.Duration(k) * 6 * time.Hour)
		v.CheckFailed(anna.address)
		for _, w := range toAsk(v, anna.address, true) {
			if k%2 == 0 {
				v.WitnessNoReport(anna.address, w)
			} else if err := witnessSaid(v, anna.address, w, report(&stale)); err != nil {
				t.Fatal(err)
			}
		}
		if v.OwnOverdue(anna.address) != nil {
			t.Fatalf("overdue alarm from a stale head: %v", v.OwnOverdue(anna.address))
		}
		if unverifiedOf(t, v, anna.address) != nil {
			break
		}
		if f.now.Sub(start) > OwnUnverified+24*time.Hour {
			t.Fatal("no unverified alarm")
		}
	}
	if d := f.now.Sub(start); d < OwnUnverified {
		t.Fatalf("alarm after %v", d)
	}
}

// The unverified alarm is not an *AlarmError: it carries no evidence and
// does not say the office misbehaved.
func TestUnverifiedIsNotMisbehaviour(t *testing.T) {
	err := error(&UnverifiedError{Address: "anna@example.org", For: OwnUnverified})
	var a *AlarmError
	if errors.As(err, &a) {
		t.Fatal("an unverified alarm is an AlarmError")
	}
	if got := err.Error(); got != "kt: the keys of anna@example.org could not be verified for 21 days" {
		t.Fatalf("message %q", got)
	}
}
