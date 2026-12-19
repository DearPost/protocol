package kt

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// How long a post office that hides a swapped key from its owner, by
// failing every check of the owner's device, keeps it hidden, over many
// schedules of checks and witnesses (section 16.8). The swapped version
// is pruned from the history 30 days after the next one: the alarm must
// come before that in every schedule.

type hidingWitness struct {
	name   string
	key    *dearpost.SigningKey
	reach  float64 // chance that an ask reaches it
	silent float64 // chance that a reached witness gives no answer in time
	refuse float64 // chance that it answers without a report (404)
}

type hiding struct {
	name      string
	gapMin    time.Duration // between checks while they fail
	gapMax    time.Duration
	offP      float64       // chance that a gap is a stretch switched off
	offMax    time.Duration // the longest such stretch
	officeHit float64       // chance that a check reaches the office and counts
	witnesses int
	reach     float64
	silent    []float64 // by witness
	refuse    []float64 // by witness
	cut       float64   // chance that the deadline cuts an ask of a reached witness
	lag       time.Duration
	restart   bool // the app saves and loads its state after every check
	unchecked bool // the app asks for the unchecked notice before every check
	// skew returns how far the device clock is off at a check, given the
	// real time since the swap.
	skew func(since time.Duration, rng *rand.Rand) time.Duration
}

// alarmKind tells which alarm ended a run of hide.
type alarmKind int

const (
	noAlarm alarmKind = iota
	overdueAlarm
	unverifiedAlarm
)

// alarmOf returns the alarm a device raises for its own address: the
// overdue alarm first, as it shows misbehaviour.
func alarmOf(v *Verifier, address string) alarmKind {
	var a *AlarmError
	if errors.As(v.OwnOverdue(address), &a) {
		return overdueAlarm
	}
	var u *UnverifiedError
	if errors.As(v.OwnUnverified(address), &u) {
		return unverifiedAlarm
	}
	return noAlarm
}

// hide runs a hiding office against one owner device and returns how long
// after the swap an alarm came, or -1 within horizon, and which. Asking
// the witnesses follows client.askWitnesses step by step.
func hide(t *testing.T, cfg hiding, seed uint64, horizon time.Duration) (time.Duration, alarmKind) {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	f, anna, v, _ := monitored(t)
	ws := map[string]*hidingWitness{}
	keys := map[string]dearpost.HybridPublicKey{}
	for i := range cfg.witnesses {
		k, _ := dearpost.NewSigningKey()
		w := &hidingWitness{name: fmt.Sprintf("w%d.org", i), key: k, reach: cfg.reach}
		if i < len(cfg.silent) {
			w.silent = cfg.silent[i]
		}
		if i < len(cfg.refuse) {
			w.refuse = cfg.refuse[i]
		}
		ws[w.name] = w
		keys[w.name] = k.Public()
	}
	policy := func(string) Policy { return Policy{Witnesses: WitnessPolicy{Keys: keys, Quorum: 1}} }
	v.Policy = policy
	f.log.put(rebind(t, anna, f.now)) // another identity, for an hour
	anna.version++
	f.tick()
	f.log.put(anna.next(t)) // Anna's identity again
	f.tick()
	swap := f.now
	var skew time.Duration
	v.Now = func() time.Time { return f.now.Add(skew) }
	report := func(w *hidingWitness) dearpost.KTWitnessReport {
		lag := time.Duration(0)
		if cfg.lag > 0 {
			lag = time.Duration(rng.Int64N(int64(cfg.lag)))
		}
		h := signedAt(t, f, f.now.Add(-lag).Truncate(time.Hour))
		rep := dearpost.KTWitnessReport{Witness: w.name, Log: f.log.name, Time: uint64(f.now.Unix()), Head: &h,
			Restarts: []dearpost.KTRestart{}, Evidence: []dearpost.KTEvidence{}}
		if err := rep.Sign(w.key); err != nil {
			t.Fatal(err)
		}
		return rep
	}
	ask := func(counted bool) {
		_, list := v.WitnessesToAsk(anna.address, counted)
		slices.Sort(list)
		rng.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
		for _, name := range list {
			w := ws[name]
			if rng.Float64() >= w.reach {
				continue // not reached
			}
			halt := rng.Float64() < cfg.cut
			switch {
			case !counted && !halt:
				v.CheckFailed(anna.address)
				counted = true
			case !counted:
				v.CheckStopped(anna.address)
			}
			switch r := rng.Float64(); {
			case halt || r < w.silent:
				v.WitnessNoAnswer(anna.address, name)
			case r < w.silent+w.refuse:
				v.WitnessNoReport(anna.address, name)
			default:
				_ = v.CheckWitnessReport(anna.address, name, report(w))
			}
			if halt || v.OwnOverdue(anna.address) != nil || counted && !v.AwaitsWitness(anna.address) {
				return
			}
		}
	}
	f.now = f.now.Add(time.Duration(rng.Int64N(int64(cfg.gapMax-cfg.gapMin) + 1)))
	for f.now.Sub(swap) < horizon {
		if cfg.skew != nil {
			skew = cfg.skew(f.now.Sub(swap), rng)
		}
		if cfg.unchecked {
			v.Unchecked(anna.address)
		}
		if rng.Float64() < cfg.officeHit {
			v.CheckFailed(anna.address)
			ask(true)
		} else {
			ask(false)
		}
		if k := alarmOf(v, anna.address); k != noAlarm {
			return f.now.Sub(swap), k
		}
		if cfg.restart {
			data, err := v.Export()
			if err != nil {
				t.Fatal(err)
			}
			nv := NewVerifier()
			if err := nv.Import(data); err != nil {
				t.Fatal(err)
			}
			nv.Now, nv.Policy = v.Now, policy
			v = nv
		}
		gap := cfg.gapMin + time.Duration(rng.Int64N(int64(cfg.gapMax-cfg.gapMin)+1))
		if cfg.offP > 0 && rng.Float64() < cfg.offP {
			gap += time.Duration(rng.Int64N(int64(cfg.offMax)))
		}
		f.now = f.now.Add(gap)
	}
	return -1, noAlarm
}

func TestHidingWindow(t *testing.T) {
	h := time.Hour
	d := 24 * h
	lag := 90 * time.Minute
	cases := []hiding{
		{name: "daily, office errors", gapMin: 23 * h, gapMax: 36 * h, officeHit: 1, witnesses: 1, reach: 1, lag: lag},
		{name: "daily, no host reached", gapMin: 23 * h, gapMax: 36 * h, witnesses: 1, reach: 1, lag: lag},
		{name: "daily, no host reached, 3 witnesses", gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 1, lag: lag},
		{name: "6h, no host reached", gapMin: 5 * h, gapMax: 6 * h, witnesses: 1, reach: 1, lag: lag},
		{name: "6h, no host, witness reached half the time", gapMin: 5 * h, gapMax: 6 * h, witnesses: 1, reach: 0.5, lag: lag},
		{name: "exactly 24h, no host", gapMin: 24 * h, gapMax: 24 * h, witnesses: 1, reach: 1, lag: lag},
		{name: "daily 23-25h, no host, witness reached half the time", gapMin: 23 * h, gapMax: 25 * h, witnesses: 1, reach: 0.5, lag: lag},
		{name: "daily, office half the time, restarts", gapMin: 23 * h, gapMax: 36 * h, officeHit: 0.5, witnesses: 2, reach: 1, lag: lag, restart: true},
		{name: "daily, off 0-5 days 30%, office errors", gapMin: 23 * h, gapMax: 36 * h, offP: 0.3, offMax: 5 * d, officeHit: 1, witnesses: 1, reach: 1, lag: lag},
		{name: "daily, off 0-10 days 30%, no host", gapMin: 23 * h, gapMax: 36 * h, offP: 0.3, offMax: 10 * d, witnesses: 1, reach: 1, lag: lag},
		{name: "24h01m-24h05m, office errors, lag 2h", gapMin: 24*h + time.Minute, gapMax: 24*h + 5*time.Minute, officeHit: 1, witnesses: 1, reach: 1, lag: 2 * h},
		{name: "6h, office errors, w0 answers 404", gapMin: 5 * h, gapMax: 6 * h, officeHit: 1, witnesses: 2, reach: 1, refuse: []float64{1}, lag: lag},
		{name: "6h, no host, w0 answers 404", gapMin: 5 * h, gapMax: 6 * h, witnesses: 2, reach: 1, refuse: []float64{1}, lag: lag},
		{name: "daily, no host, w0 answers 404", gapMin: 23 * h, gapMax: 36 * h, witnesses: 2, reach: 1, refuse: []float64{1}, lag: lag},
		{name: "6h, office errors, witness answers 30%", gapMin: 5 * h, gapMax: 6 * h, officeHit: 1, witnesses: 1, reach: 1, silent: []float64{0.7}, lag: lag},
		{name: "daily, no host, witness answers 30%", gapMin: 23 * h, gapMax: 36 * h, witnesses: 1, reach: 1, silent: []float64{0.7}, lag: lag},
		{name: "6h, office errors, deadline cuts 70%", gapMin: 5 * h, gapMax: 6 * h, officeHit: 1, witnesses: 1, reach: 1, cut: 0.7, lag: lag},
		{name: "6h, no host, deadline cuts 70%", gapMin: 5 * h, gapMax: 6 * h, witnesses: 1, reach: 1, cut: 0.7, lag: lag},
		{name: "daily, no host, 3 witnesses, 2 answer 404, restarts", gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 1, refuse: []float64{1, 1}, lag: lag, restart: true},
		{name: "6h, no host, 3 witnesses, deadline cuts 70%", gapMin: 5 * h, gapMax: 6 * h, witnesses: 3, reach: 1, cut: 0.7, lag: lag},
		{name: "6h, no host, 3 witnesses, deadline cuts 50%", gapMin: 5 * h, gapMax: 6 * h, witnesses: 3, reach: 1, cut: 0.5, lag: lag},
		{name: "6h, no host, deadline cuts 50%", gapMin: 5 * h, gapMax: 6 * h, witnesses: 1, reach: 1, cut: 0.5, lag: lag},
		{name: "6h, office errors, 3 witnesses each silent 70%", gapMin: 5 * h, gapMax: 6 * h, officeHit: 1, witnesses: 3, reach: 1, silent: []float64{0.7, 0.7, 0.7}, lag: lag},
		{name: "daily, no host, 3 witnesses each silent 70%", gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 1, silent: []float64{0.7, 0.7, 0.7}, lag: lag},
		{name: "daily, no host, 3 witnesses, deadline cuts 50%", gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 1, cut: 0.5, lag: lag},
		{name: "daily, no host, deadline cuts 50%", gapMin: 23 * h, gapMax: 36 * h, witnesses: 1, reach: 1, cut: 0.5, lag: lag},
	}
	runHiding(t, cases, 200)
}

// hidingSeeds returns how many seeds a simulation runs: n, fewer in short
// mode and under the race detector.
func hidingSeeds(n int) int {
	switch {
	case underRace:
		return max(2, n/50)
	case testing.Short():
		return max(10, n/10)
	}
	return n
}

// runHiding runs each schedule over many seeds and fails if a swapped key
// stays hidden until the version is pruned (HistoryWindow) in any.
func runHiding(t *testing.T, cases []hiding, seeds int) {
	t.Helper()
	seeds = hidingSeeds(seeds)
	for _, c := range cases {
		worst, sum, n, never, unverified := time.Duration(0), time.Duration(0), 0, 0, 0
		for s := range seeds {
			at, kind := hide(t, c, uint64(s)+1, 60*24*time.Hour)
			if at < 0 {
				never++
				continue
			}
			if kind == unverifiedAlarm {
				unverified++
			}
			worst, sum, n = max(worst, at), sum+at, n+1
		}
		t.Logf("%-62s worst %5.1f d, mean %5.1f d, unverified alarm %3d, none in 60 days %d of %d", c.name, worst.Hours()/24,
			(sum/time.Duration(max(n, 1))).Hours()/24, unverified, never, seeds)
		if never > 0 || worst >= HistoryWindow {
			t.Errorf("%s: a swapped key stays hidden for %v (none in 60 days: %d of %d)", c.name, worst, never, seeds)
		}
	}
}

// Witnesses that answer 404 often, a system that wakes the app before the
// 5 hours a witness that gave no answer waits, witnesses kept from
// answering at the device's address, and combinations: the alarm comes
// before the pruning in each, by the unverified alarm where the witnesses
// cannot show the log kept publishing.
func TestHidingWindowWitnessAnswers(t *testing.T) {
	h := time.Hour
	d := 24 * h
	lag := 90 * time.Minute
	all := func(p float64) []float64 { return []float64{p, p, p} }
	runHiding(t, []hiding{
		{name: "6h, no host, w0 404 always, 2 w", gapMin: 5 * h, gapMax: 6 * h, witnesses: 2, reach: 1, refuse: []float64{1}, lag: lag},
		{name: "daily, no host, 3 w, w0,w1 404 always, restarts", gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 1, refuse: []float64{1, 1}, lag: lag, restart: true},
		{name: "6h, no host, 1 w 404 70%", gapMin: 5 * h, gapMax: 6 * h, witnesses: 1, reach: 1, refuse: []float64{0.7}, lag: lag},
		{name: "daily, no host, 1 w 404 70%", gapMin: 23 * h, gapMax: 36 * h, witnesses: 1, reach: 1, refuse: []float64{0.7}, lag: lag},
		{name: "6h, no host, 3 w 404 70% each", gapMin: 5 * h, gapMax: 6 * h, witnesses: 3, reach: 1, refuse: all(0.7), lag: lag},
		{name: "daily, no host, 3 w 404 70% each", gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 1, refuse: all(0.7), lag: lag},
		{name: "4h-6h, no host, 1 w silent 70%", gapMin: 4 * h, gapMax: 6 * h, witnesses: 1, reach: 1, silent: []float64{0.7}, lag: lag},
		{name: "4h-5h, no host, 1 w silent 70%", gapMin: 4 * h, gapMax: 5 * h, witnesses: 1, reach: 1, silent: []float64{0.7}, lag: lag},
		{name: "4h-5h, no host, 1 w, deadline cuts 70%", gapMin: 4 * h, gapMax: 5 * h, witnesses: 1, reach: 1, cut: 0.7, lag: lag},
		{name: "6h, no host, 3 w silent 50% + deadline 50%", gapMin: 5 * h, gapMax: 6 * h, witnesses: 3, reach: 1, silent: all(0.5), cut: 0.5, lag: lag},
		{name: "daily, no host, 3 w silent 50% + deadline 50%", gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 1, silent: all(0.5), cut: 0.5, lag: lag},
		{name: "6h, no host, w0 429 always, w1 404 always, w2 ok", gapMin: 5 * h, gapMax: 6 * h, witnesses: 3, reach: 1, silent: []float64{1}, refuse: []float64{0, 1}, lag: lag},
		{name: "daily, no host, w0 429 always, w1 404 always, w2 ok", gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 1, silent: []float64{1}, refuse: []float64{0, 1}, lag: lag},
		{name: "daily, off 0-10d 30%, no host, 3 w silent 70%", gapMin: 23 * h, gapMax: 36 * h, offP: 0.3, offMax: 10 * d, witnesses: 3, reach: 1, silent: all(0.7), lag: lag},
		{name: "daily, no host, 3 w reach 50%, deadline 50%", gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 0.5, cut: 0.5, lag: lag},
		{name: "daily, no host, 3 w silent 70% + 404 20%", gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 1, silent: all(0.7), refuse: all(0.2), lag: lag},
		{name: "daily 23-25h, no host, 1 w reach 50%, silent 50%", gapMin: 23 * h, gapMax: 25 * h, witnesses: 1, reach: 0.5, silent: []float64{0.5}, lag: lag},
		{name: "6h, no host, 1 w, deadline cuts 90%", gapMin: 5 * h, gapMax: 6 * h, witnesses: 1, reach: 1, cut: 0.9, lag: lag},
		{name: "daily, office errors, 1 w, deadline cuts 70%", gapMin: 23 * h, gapMax: 36 * h, officeHit: 1, witnesses: 1, reach: 1, cut: 0.7, lag: lag},
		{name: "daily, no host, 3 w, deadline cuts 70%", gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 1, cut: 0.7, lag: lag},
		{name: "daily, no host, 2 w, deadline cuts 50%", gapMin: 23 * h, gapMax: 36 * h, witnesses: 2, reach: 1, cut: 0.5, lag: lag},
		{name: "12h, no host, 3 w, deadline cuts 70%", gapMin: 11 * h, gapMax: 13 * h, witnesses: 3, reach: 1, cut: 0.7, lag: lag},
		{name: "6h, no host, 1 w reached 10%, silent 50%", gapMin: 5 * h, gapMax: 6 * h, witnesses: 1, reach: 0.1, silent: []float64{0.5}, lag: lag},
	}, 200)
}

// Every ask of every witness answered 429 (or none answering) at a share
// p of asks: the unverified alarm bounds the window even when the
// witnesses never answer.
func TestHidingWindowWitnessesDenied(t *testing.T) {
	h := time.Hour
	lag := 90 * time.Minute
	all := func(p float64) []float64 { return []float64{p, p, p} }
	var cases []hiding
	for _, p := range []float64{0.01, 0.5, 0.9, 0.95, 0.99, 1} {
		cases = append(cases,
			hiding{name: fmt.Sprintf("6h, office errors, 3 w, denied %.2f", p), gapMin: 5 * h, gapMax: 6 * h, officeHit: 1, witnesses: 3, reach: 1, silent: all(p), lag: lag},
			hiding{name: fmt.Sprintf("6h, no host, 3 w, denied %.2f", p), gapMin: 5 * h, gapMax: 6 * h, witnesses: 3, reach: 1, silent: all(p), lag: lag},
			hiding{name: fmt.Sprintf("daily, no host, 3 w, denied %.2f", p), gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 1, silent: all(p), lag: lag},
		)
	}
	runHiding(t, cases, 100)
}

// Device clocks off both ways, at random checks or for stretches.
func TestHidingWindowSkew(t *testing.T) {
	h := time.Hour
	d := 24 * h
	lag := 90 * time.Minute
	randSkew := func(p float64, most time.Duration, both bool) func(time.Duration, *rand.Rand) time.Duration {
		return func(_ time.Duration, rng *rand.Rand) time.Duration {
			if rng.Float64() >= p {
				return 0
			}
			s := time.Duration(rng.Int64N(int64(most)))
			if both && rng.IntN(2) == 0 {
				return -s
			}
			return s
		}
	}
	window := func(from, to, off time.Duration) func(time.Duration, *rand.Rand) time.Duration {
		return func(since time.Duration, _ *rand.Rand) time.Duration {
			if since >= from && since < to {
				return off
			}
			return 0
		}
	}
	half := []float64{0.5, 0.5, 0.5}
	runHiding(t, []hiding{
		{name: "6h, no host, 30% checks +-0-40d, 3 w silent 50%", gapMin: 5 * h, gapMax: 6 * h, witnesses: 3, reach: 1, silent: half, lag: lag, skew: randSkew(0.3, 40*d, true)},
		{name: "daily, no host, 30% checks +-0-40d, 3 w silent 50%", gapMin: 23 * h, gapMax: 36 * h, witnesses: 3, reach: 1, silent: half, lag: lag, skew: randSkew(0.3, 40*d, true)},
		{name: "daily, office errors, 30% checks +-0-40d", gapMin: 23 * h, gapMax: 36 * h, officeHit: 1, witnesses: 1, reach: 1, lag: lag, skew: randSkew(0.3, 40*d, true)},
		{name: "6h, office errors, behind 1h-3h 50% of checks", gapMin: 5 * h, gapMax: 6 * h, officeHit: 1, witnesses: 1, reach: 1, lag: lag,
			skew: func(_ time.Duration, rng *rand.Rand) time.Duration {
				if rng.IntN(2) == 0 {
					return -h - time.Duration(rng.Int64N(int64(2*h)))
				}
				return 0
			}},
		{name: "6h, no host, behind 10d days 0-10, then right", gapMin: 6 * h, gapMax: 6 * h, witnesses: 1, reach: 1, lag: lag, skew: window(0, 10*d, -10*d)},
		{name: "6h, office errors, behind 10d days 0-20, then right", gapMin: 6 * h, gapMax: 6 * h, officeHit: 1, witnesses: 1, reach: 1, lag: lag, skew: window(0, 20*d, -10*d)},
		{name: "6h, no host, behind 6m always", gapMin: 6 * h, gapMax: 6 * h, witnesses: 1, reach: 1, lag: lag, skew: window(0, 60*d, -6*time.Minute)},
		{name: "6h, no host, behind 4m always", gapMin: 6 * h, gapMax: 6 * h, witnesses: 1, reach: 1, lag: lag, skew: window(0, 60*d, -4*time.Minute)},
		{name: "6h, no host, ahead 40d day 1, behind 3m after", gapMin: 6 * h, gapMax: 6 * h, witnesses: 1, reach: 1, lag: lag,
			skew: func(since time.Duration, _ *rand.Rand) time.Duration {
				if since >= d && since < 30*h {
					return 40 * d
				}
				return -3 * time.Minute
			}},
		{name: "daily, office errors, +-40d 30%, unchecked asked, restarts, 3 w silent 50%", gapMin: 23 * h, gapMax: 36 * h, officeHit: 1, witnesses: 3, reach: 1, silent: half, lag: lag,
			skew: randSkew(0.3, 40*d, true), unchecked: true, restart: true},
	}, 100)
}

// honest is a schedule of an honest post office and one owner device.
type honest struct {
	name           string
	gapMin, gapMax time.Duration // between checks
	offP           float64       // chance that a gap is a stretch switched off
	offMax         time.Duration
	noNet          float64 // chance that a check reaches no host at all
	errs           float64 // chance that the office answers a check with an error while its log publishes
	outages        int     // whole outages of the office, its log included, in 60 days
	outageMax      time.Duration
	witnesses      int
	silent         float64 // chance that a reached witness gives no answer
	skew           func(since time.Duration, rng *rand.Rand) time.Duration
}

// honestRun runs an honest office against one device for 60 days and
// returns how many times each alarm was raised; an unverified alarm
// counts only when a check passed less than OwnUnverified before, since
// otherwise what it says is true. A check passes when the
// device reaches the office, the office is up and answers, and the device
// clock lets the answer's head be fresh (section 16.7); a check that
// failed asks the witnesses as client.askWitnesses does.
func honestRun(t *testing.T, cfg honest, seed uint64) (overdue, unverified int) {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed, seed^0x3c6ef372fe94f82b))
	f, anna, v, _ := monitored(t)
	keys := map[string]dearpost.HybridPublicKey{}
	wkeys := map[string]*dearpost.SigningKey{}
	for i := range cfg.witnesses {
		k, _ := dearpost.NewSigningKey()
		name := fmt.Sprintf("w%d.org", i)
		keys[name], wkeys[name] = k.Public(), k
	}
	v.Policy = func(string) Policy { return Policy{Witnesses: WitnessPolicy{Keys: keys, Quorum: 1}} }
	start := f.now
	type outage struct{ from, to time.Time }
	var outs []outage
	for range cfg.outages {
		from := start.Add(time.Duration(rng.Int64N(int64(50 * 24 * time.Hour))))
		outs = append(outs, outage{from, from.Add(time.Duration(rng.Int64N(int64(cfg.outageMax))))})
	}
	// Outages that overlap are one: the log stopped at the first start.
	slices.SortFunc(outs, func(a, b outage) int { return a.from.Compare(b.from) })
	var merged []outage
	for _, o := range outs {
		if n := len(merged); n > 0 && !o.from.After(merged[n-1].to) {
			if o.to.After(merged[n-1].to) {
				merged[n-1].to = o.to
			}
			continue
		}
		merged = append(merged, o)
	}
	// down reports whether the office is down at at, and since when.
	down := func(at time.Time) (bool, time.Time) {
		for _, o := range merged {
			if !at.Before(o.from) && at.Before(o.to) {
				return true, o.from
			}
		}
		return false, time.Time{}
	}
	var skew time.Duration
	v.Now = func() time.Time { return f.now.Add(skew) }
	report := func(w string, head time.Time) dearpost.KTWitnessReport {
		h := signedAt(t, f, head.Add(-time.Duration(rng.Int64N(int64(90*time.Minute)))).Truncate(time.Hour))
		rep := dearpost.KTWitnessReport{Witness: w, Log: f.log.name, Time: uint64(f.now.Unix()), Head: &h,
			Restarts: []dearpost.KTRestart{}, Evidence: []dearpost.KTEvidence{}}
		if err := rep.Sign(wkeys[w]); err != nil {
			t.Fatal(err)
		}
		return rep
	}
	raised := alarmKind(noAlarm)
	passed := start
	for f.now.Sub(start) < 60*24*time.Hour {
		gap := cfg.gapMin + time.Duration(rng.Int64N(int64(cfg.gapMax-cfg.gapMin)+1))
		if cfg.offP > 0 && rng.Float64() < cfg.offP {
			gap += time.Duration(rng.Int64N(int64(cfg.offMax)))
		}
		f.now = f.now.Add(gap)
		skew = 0
		if cfg.skew != nil {
			skew = cfg.skew(f.now.Sub(start), rng)
		}
		if rng.Float64() < cfg.noNet {
			continue // nothing reached: nothing counts, no witness is reached
		}
		isDown, since := down(f.now)
		fresh := skew >= -MaxHeadFuture && skew <= MaxHeadAge
		if !isDown && fresh && rng.Float64() >= cfg.errs {
			v.mu.Lock()
			v.st.Own[anna.address] = v.passed(anna.address, v.st.Own[anna.address], f.log.id(), uint64(f.now.Unix()), v.now())
			v.mu.Unlock()
			raised = noAlarm
			passed = f.now
			continue
		}
		counted := !isDown || rng.IntN(2) == 0 // a whole outage refuses connections half the time
		if counted {
			v.CheckFailed(anna.address)
		}
		head := f.now
		if isDown {
			head = since // the log stopped with the office
		}
		_, list := v.WitnessesToAsk(anna.address, counted)
		slices.Sort(list)
		for _, w := range list {
			if !counted {
				v.CheckFailed(anna.address)
				counted = true
			}
			if rng.Float64() < cfg.silent {
				v.WitnessNoAnswer(anna.address, w)
			} else {
				_ = v.CheckWitnessReport(anna.address, w, report(w, head))
			}
			if v.OwnOverdue(anna.address) != nil || !v.AwaitsWitness(anna.address) {
				break
			}
		}
		// An alarm is counted once until a check passes again.
		if k := alarmOf(v, anna.address); k != noAlarm && k != raised {
			if k == overdueAlarm {
				overdue++
			} else if f.now.Sub(passed) < OwnUnverified {
				unverified++
			}
			raised = k
		}
	}
	return overdue, unverified
}

// An honest post office, outages of up to two weeks, devices switched off
// or without a network for long, wrong clocks and witnesses that do not
// answer raise no unverified alarm before three weeks without a passed
// check (outages that overlap can last that long). The overdue alarm comes where it
// did before: after 48 hours of failed checks while the log published,
// which an office that answers errors for that long earns.
func TestHonestAlarms(t *testing.T) {
	h := time.Hour
	d := 24 * h
	randSkew := func(p float64, most time.Duration) func(time.Duration, *rand.Rand) time.Duration {
		return func(_ time.Duration, rng *rand.Rand) time.Duration {
			if rng.Float64() >= p {
				return 0
			}
			s := time.Duration(rng.Int64N(int64(most)))
			if rng.IntN(2) == 0 {
				return -s
			}
			return s
		}
	}
	cases := []honest{
		{name: "6h, errors 30%", gapMin: 5 * h, gapMax: 6 * h, errs: 0.3, witnesses: 1},
		{name: "daily, errors 30%", gapMin: 23 * h, gapMax: 36 * h, errs: 0.3, witnesses: 1},
		{name: "daily, off 0-10d 30%, errors 30%", gapMin: 23 * h, gapMax: 36 * h, offP: 0.3, offMax: 10 * d, errs: 0.3, witnesses: 3},
		{name: "daily, off 0-30d 20%, errors 50%", gapMin: 23 * h, gapMax: 36 * h, offP: 0.2, offMax: 30 * d, errs: 0.5, witnesses: 3},
		{name: "6h, no network 50%, errors 30%", gapMin: 5 * h, gapMax: 6 * h, noNet: 0.5, errs: 0.3, witnesses: 2},
		{name: "6h, two outages up to 14 days", gapMin: 5 * h, gapMax: 6 * h, outages: 2, outageMax: 14 * d, witnesses: 3},
		{name: "daily, two outages up to 14 days, off 0-10d 30%", gapMin: 23 * h, gapMax: 36 * h, offP: 0.3, offMax: 10 * d, outages: 2, outageMax: 14 * d, witnesses: 3, silent: 0.5},
		{name: "6h, outage up to 20 days, errors 30%, witness silent 50%", gapMin: 5 * h, gapMax: 6 * h, outages: 1, outageMax: 20 * d, errs: 0.3, witnesses: 1, silent: 0.5},
		{name: "6h, 30% checks with the clock +-0-40d", gapMin: 5 * h, gapMax: 6 * h, witnesses: 2, skew: randSkew(0.3, 40*d)},
		{name: "daily, 30% checks with the clock +-0-40d, errors 30%", gapMin: 23 * h, gapMax: 36 * h, errs: 0.3, witnesses: 2, skew: randSkew(0.3, 40*d)},
		{name: "6h, clock behind 10 days for days 0-20", gapMin: 5 * h, gapMax: 6 * h, witnesses: 2,
			skew: func(since time.Duration, _ *rand.Rand) time.Duration {
				if since < 20*d {
					return -10 * d
				}
				return 0
			}},
		{name: "6h, clock ahead 1-2h always", gapMin: 5 * h, gapMax: 6 * h, witnesses: 2,
			skew: func(_ time.Duration, rng *rand.Rand) time.Duration { return h + time.Duration(rng.Int64N(int64(h))) }},
	}
	seeds := hidingSeeds(200)
	for _, c := range cases {
		overdue, unverified, devices := 0, 0, 0
		for s := range seeds {
			o, u := honestRun(t, c, uint64(s)+1)
			overdue, unverified = overdue+o, unverified+u
			if o+u > 0 {
				devices++
			}
		}
		t.Logf("%-58s overdue alarms %3d, unverified alarms %3d, devices with an alarm %3d of %d", c.name, overdue, unverified, devices, seeds)
		if unverified > 0 {
			t.Errorf("%s: %d unverified alarms with an honest office", c.name, unverified)
		}
	}
}
