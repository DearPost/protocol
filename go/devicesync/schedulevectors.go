package devicesync

import (
	"fmt"
	"slices"
	"time"
)

// ScheduleVectors fix when letters show (SYNC.md 6.7, 7.1).
type ScheduleVectors struct {
	Description string       `json:"description"`
	Clock       []ClockCase  `json:"clock"`
	Newest      []NewestCase `json:"newest"`
}

// ClockCase is one device's delivery hours over a few days, and the
// letters each of them shows.
type ClockCase struct {
	Name   string `json:"name"`
	Covers string `json:"covers"`
	Notes  string `json:"notes"`
	// The device starts with this schedule, chosen and taken at Since.
	Schedule Schedule `json:"schedule"`
	Since    Stamp    `json:"since"`
	// Last, when given, is the device's last when it starts, as a device
	// of an earlier version kept it: the moment it carried out its last
	// delivery hour. Absent: none.
	Last      Stamp       `json:"last,omitempty"`
	LastLocal string      `json:"last_local,omitempty"`
	Steps     []ClockStep `json:"steps"`
}

// ClockLetter is a letter the device fetches from its post office.
type ClockLetter struct {
	ID string `json:"id"`
	// Accepted is when the post office accepted the letter, as the
	// device's clock counts it (SYNC.md 7.1): when it reached the owner.
	Accepted      Stamp  `json:"accepted"`
	AcceptedLocal string `json:"accepted_local"`
	// Office, where the device's clock is wrong, is what the post office
	// said, from which Accepted follows: now - (Office.Now -
	// Office.Accepted), in milliseconds.
	Office *OfficeTimes `json:"office,omitempty"`
}

// OfficeTimes are times by the post office's clock, in Unix seconds as it
// sends them.
type OfficeTimes struct {
	Accepted uint64 `json:"accepted"` // of the inbox item
	Now      uint64 `json:"now"`      // the DearPost-Time of the answer
}

// ClockStep is the app running at one moment.
type ClockStep struct {
	// Local is Now as the device's clock shows it, for reading.
	Local string `json:"local"`
	Now   Stamp  `json:"now"`
	Zone  string `json:"zone"`
	// Fetch are the letters the device fetches from its post office at
	// this step, before it runs.
	Fetch []ClockLetter `json:"fetch,omitempty"`
	// Take is a schedule the owner chose now on this device or the device
	// received now: after carrying out what was due, it applies.
	Take *Schedule `json:"take,omitempty"`
	// Chosen is when the owner chose Take, the stamp of its register, for
	// a schedule chosen on another device; absent: now.
	Chosen      *Stamp `json:"chosen,omitempty"`
	ChosenLocal string `json:"chosen_local,omitempty"`
	DeliveryHours
	// DueLocal and NextLocal are the hand-written expectations: the same
	// moments as the device's clock shows them, "" for none.
	DueLocal  string `json:"due_local"`
	NextLocal string `json:"next_local"`
	// ShowsBeforeLocal, where written, is the hand-written expectation of
	// ShowsBefore.
	ShowsBeforeLocal *string `json:"shows_before_local,omitempty"`
	// mustShown and mustDelivered are the hand-written expectations of
	// Shown and Delivered; nil: none.
	mustShown, mustDelivered []string
}

// DeliveryHours are the outputs of one run.
type DeliveryHours struct {
	// Due is the time of the schedule of the delivery hour carried out
	// now, which becomes last, 0 for none.
	Due Stamp `json:"due"`
	// Next is the moment the next delivery hour comes.
	Next Stamp `json:"next"`
	// ShowsBefore: after the run, a letter that reached the owner before
	// this moment shows at once (SYNC.md 7.1); 0 for none.
	ShowsBefore Stamp `json:"shows_before"`
	// Shown are the letters fetched so far that show after the step, in
	// order; Delivered are those the delivery hour carried out at this
	// step shows, with its notification, and marks shown.
	Shown     []string `json:"shown"`
	Delivered []string `json:"delivered"`
}

func (d DeliveryHours) equal(o DeliveryHours) bool {
	return d.Due == o.Due && d.Next == o.Next && d.ShowsBefore == o.ShowsBefore && slices.Equal(d.Shown, o.Shown) && slices.Equal(d.Delivered, o.Delivered)
}

// NewestCase is one app that holds several addresses.
type NewestCase struct {
	Name   string `json:"name"`
	Covers string `json:"covers"`
	Notes  string `json:"notes"`
	// States is the state of each address.
	States []HexBytes `json:"states"`
	// Schedule is the one schedule the app uses and writes to each state,
	// or null.
	Schedule *Schedule `json:"schedule"`
}

const localForm = "2006-01-02 15:04"

func localTime(t Stamp, loc *time.Location) string {
	if t == 0 {
		return ""
	}
	return time.UnixMilli(int64(t)).In(loc).Format(localForm)
}

// clockHead is the head of a letter of a clock case.
func clockHead(name string) *LetterHead {
	return parsedHead(vHead(TypeLetter, vX, "K1", "", "clock "+name))
}

func runClock(c ClockCase) ([]DeliveryHours, error) {
	clock := Clock{Schedule: c.Schedule, Since: c.Since, Last: c.Last, Chosen: c.Since}
	d := NewReplica()
	names := map[EnvelopeID]string{}
	var out []DeliveryHours
	for i, s := range c.Steps {
		loc, err := time.LoadLocation(s.Zone)
		if err != nil {
			return nil, fmt.Errorf("step %d: %w", i, err)
		}
		// The device fetches first. A letter that reached the owner
		// before its last delivery hour shows at once; any other is held.
		var fetched []EnvelopeID
		for _, l := range s.Fetch {
			if o := l.Office; o != nil && s.Now-Stamp(o.Now-o.Accepted)*1000 != l.Accepted {
				return nil, fmt.Errorf("step %d: letter %s: accepted does not follow from the post office's times", i, l.ID)
			}
			id := vEnv("clock " + l.ID)
			if _, ok := names[id]; ok {
				return nil, fmt.Errorf("step %d: letter %s again", i, l.ID)
			}
			names[id] = l.ID
			d.ReceiveLetter(s.Now, id, clockHead(l.ID))
			d.Fetched(id, l.Accepted)
			d.Hold(id)
			fetched = append(fetched, id)
		}
		d.ShowArrivedBefore(s.Now, clock.ShowsBefore(s.Now, loc))
		sch := clock.Schedule
		if s.Take != nil {
			sch = *s.Take
		}
		chosen := s.Now
		if s.Chosen != nil {
			chosen = *s.Chosen
		}
		got := DeliveryHours{Shown: []string{}, Delivered: []string{}}
		if got.Due = clock.Take(s.Now, loc, sch, chosen); got.Due > 0 {
			for _, id := range d.Deliver(s.Now, got.Due) {
				got.Delivered = append(got.Delivered, names[id])
			}
		}
		d.ShowArrivedBefore(s.Now, clock.ShowsBefore(s.Now, loc))
		// What it fetched now and waited a day at the post office waits
		// no longer, whatever the schedule says.
		d.ShowOverdue(s.Now, fetched)
		for id, n := range names {
			if !d.Hidden[id] {
				got.Shown = append(got.Shown, n)
			}
		}
		slices.Sort(got.Shown)
		slices.Sort(got.Delivered)
		got.Next, got.ShowsBefore = clock.Next(s.Now, loc), clock.ShowsBefore(s.Now, loc)
		out = append(out, got)
	}
	return out, nil
}

func runNewest(c NewestCase) (*Schedule, error) {
	var settings []*Settings
	for i, b := range c.States {
		s, err := DecodeState(b)
		if err != nil {
			return nil, fmt.Errorf("state %d: %w", i, err)
		}
		settings = append(settings, s.Settings)
	}
	l := NewestSchedule(settings...)
	if l == nil {
		return nil, nil
	}
	sch, err := ParseSchedule(l.V)
	return &sch, err
}

func (v ScheduleVectors) run() (map[string][]DeliveryHours, map[string]*Schedule, error) {
	clock, newest := map[string][]DeliveryHours{}, map[string]*Schedule{}
	var err error
	for _, c := range v.Clock {
		if clock[c.Name], err = runClock(c); err != nil {
			return nil, nil, fmt.Errorf("schedule %s: %w", c.Name, err)
		}
	}
	for _, c := range v.Newest {
		if newest[c.Name], err = runNewest(c); err != nil {
			return nil, nil, fmt.Errorf("newest %s: %w", c.Name, err)
		}
	}
	return clock, newest, nil
}

// fill records the outputs and returns every hand-written expectation
// that is not met.
func (v ScheduleVectors) fill() []error {
	clock, newest, err := v.run()
	if err != nil {
		return []error{err}
	}
	var errs []error
	for _, c := range v.Clock {
		for i, got := range clock[c.Name] {
			s := &c.Steps[i]
			loc, _ := time.LoadLocation(s.Zone)
			s.DeliveryHours = got
			if due, next := localTime(got.Due, loc), localTime(got.Next, loc); due != s.DueLocal || next != s.NextLocal {
				errs = append(errs, fmt.Errorf("schedule %s step %d (%s): due %q, next %q; want %q, %q", c.Name, i, s.Local, due, next, s.DueLocal, s.NextLocal))
			}
			if shows := localTime(got.ShowsBefore, loc); s.ShowsBeforeLocal != nil && shows != *s.ShowsBeforeLocal {
				errs = append(errs, fmt.Errorf("schedule %s step %d (%s): shows before %q; want %q", c.Name, i, s.Local, shows, *s.ShowsBeforeLocal))
			}
			if !slices.Equal(got.Shown, sortedNames(s.mustShown)) || !slices.Equal(got.Delivered, sortedNames(s.mustDelivered)) {
				errs = append(errs, fmt.Errorf("schedule %s step %d (%s): shown %v, delivered %v; want %v, %v", c.Name, i, s.Local, got.Shown, got.Delivered, s.mustShown, s.mustDelivered))
			}
		}
	}
	for _, c := range v.Newest {
		if !sameSchedule(c.Schedule, newest[c.Name]) {
			errs = append(errs, fmt.Errorf("newest %s: %v, want %v", c.Name, newest[c.Name], c.Schedule))
		}
	}
	return errs
}

func sortedNames(n []string) []string {
	out := append([]string{}, n...)
	slices.Sort(out)
	return out
}

func sameSchedule(a, b *Schedule) bool {
	return (a == nil) == (b == nil) && (a == nil || a.Equal(*b))
}

func (v ScheduleVectors) compare(r *Results) []string {
	var bad []string
	for _, c := range v.Clock {
		var want []DeliveryHours
		for _, s := range c.Steps {
			want = append(want, s.DeliveryHours)
		}
		if got := r.Schedule[c.Name]; !slices.EqualFunc(got, want, DeliveryHours.equal) {
			bad = append(bad, fmt.Sprintf("schedule %s: %v, want %v", c.Name, got, want))
		}
	}
	for _, c := range v.Newest {
		if got, ok := r.Newest[c.Name]; !ok || !sameSchedule(got, c.Schedule) {
			bad = append(bad, fmt.Sprintf("newest %s: %v, want %v", c.Name, got, c.Schedule))
		}
	}
	return bad
}

// ------------------------------------------------------------------ cases

func ptrSch(s Schedule) *Schedule { return &s }

// localStamp is the moment a clock in the zone shows the local time.
func localStamp(zone, local string) Stamp {
	loc, err := time.LoadLocation(zone)
	if err != nil {
		panic(err)
	}
	t, err := time.ParseInLocation(localForm, local, loc)
	if err != nil {
		panic(err)
	}
	return Stamp(t.UnixMilli())
}

func clockStep(zone, local, due, next string) ClockStep {
	return ClockStep{Local: local, Now: localStamp(zone, local), Zone: zone, DueLocal: due, NextLocal: next}
}

func (s ClockStep) take(sch Schedule) ClockStep { s.Take = &sch; return s }

// chosenAt: the schedule taken was chosen on another device at local.
func (s ClockStep) chosenAt(local string) ClockStep {
	t := localStamp(s.Zone, local)
	s.Chosen, s.ChosenLocal = &t, local
	return s
}

// shows is the hand-written expectation of ShowsBefore.
func (s ClockStep) shows(local string) ClockStep { s.ShowsBeforeLocal = &local; return s }

// fetch: the device fetches letters at this step, given as pairs of a
// name and the local time the post office accepted it.
func (s ClockStep) fetch(pairs ...string) ClockStep {
	for i := 0; i < len(pairs); i += 2 {
		s.Fetch = append(s.Fetch, ClockLetter{ID: pairs[i], Accepted: localStamp(s.Zone, pairs[i+1]), AcceptedLocal: pairs[i+1]})
	}
	return s
}

// fetchBy is fetch for a device whose clock is wrong: office is the right
// time in its zone, and the pairs name the local time by the post office's
// clock at which it accepted each letter.
func (s ClockStep) fetchBy(office string, pairs ...string) ClockStep {
	now := localStamp(s.Zone, office)
	for i := 0; i < len(pairs); i += 2 {
		at := localStamp(s.Zone, pairs[i+1])
		loc, _ := time.LoadLocation(s.Zone)
		mine := s.Now - (now - at)
		s.Fetch = append(s.Fetch, ClockLetter{ID: pairs[i], Accepted: mine, AcceptedLocal: localTime(mine, loc), Office: &OfficeTimes{Accepted: uint64(at / 1000), Now: uint64(now / 1000)}})
	}
	return s
}

// showing is the hand-written expectation of Shown: every letter fetched
// so far that shows after the step.
func (s ClockStep) showing(names ...string) ClockStep { s.mustShown = names; return s }

// delivers is the hand-written expectation of Delivered.
func (s ClockStep) delivers(names ...string) ClockStep { s.mustDelivered = names; return s }

func clockCase(name, notes string, sch Schedule, since string, steps ...ClockStep) ClockCase {
	covers := "6.7"
	for _, s := range steps {
		if len(s.Fetch) > 0 {
			covers = "6.7; 7.1"
		}
	}
	return ClockCase{Name: name, Covers: covers, Notes: notes, Schedule: sch, Since: localStamp(steps[0].Zone, since), Steps: steps}
}

// lastAt: the device starts with last at local, as an earlier version
// kept it.
func (c ClockCase) lastAt(local string) ClockCase {
	c.Last, c.LastLocal = localStamp(c.Steps[0].Zone, local), local
	return c
}

func scheduleVectors() ScheduleVectors {
	const (
		vienna = "Europe/Vienna"
		london = "Europe/London"
		york   = "America/New_York"
		tokyo  = "Asia/Tokyo"
		kolk   = "Asia/Kolkata"
		lord   = "Australia/Lord_Howe"
	)
	v := ScheduleVectors{Description: "SYNC.md 6.7 and 7.1: when letters show. clock: one device starts with schedule, taken at since, with last if given and otherwise no delivery hour carried out yet. At each step the app runs at now, with the device's clocks in zone. It first fetches the letters of fetch, each of which reached the owner at accepted, and holds them. Then it carries out the delivery hour that came since its last run (due: its time of the schedule, which becomes last; 0 for none) and then takes the new schedule if there is one (take). A step that takes another schedule carries out only what came by the old one by the moment the owner chose the new one (chosen, or now); a time of the new one that came since comes at the next step. next is the moment the next delivery hour comes; a letter that reached the owner before shows_before shows at once. Last, a letter fetched at this very step whose accepted is 24 hours or longer before now shows at once and is marked shown, whatever the schedule says; one fetched at an earlier step keeps waiting. office, where the device's clock is wrong: the same acceptance and the moment of the answer by the post office's clock, in Unix seconds; accepted is now minus the time between them. delivered: the letters the delivery hour of this step shows, with its notification, and marks shown; shown: every letter fetched so far that shows after the step. The *_local fields are the same moments as the device's clock shows them. newest: the states of the addresses one app holds, and the one schedule the app uses."}
	v.Clock = []ClockCase{
		clockCase("hourly-on-the-hour", "Every hour from 8:00 to 21:00. Letters of the night wait for 8:00. An app that did not run for hours carries out only the last delivery hour, 13:00, at 13:20; the next one comes at 14:00, as on the owner's other devices.",
			Hourly(8, 21), "2026-06-01 07:10",
			clockStep(vienna, "2026-06-01 07:10", "", "2026-06-01 08:00"),
			clockStep(vienna, "2026-06-01 08:00", "2026-06-01 08:00", "2026-06-01 09:00"),
			clockStep(vienna, "2026-06-01 08:59", "", "2026-06-01 09:00"),
			clockStep(vienna, "2026-06-01 13:20", "2026-06-01 13:00", "2026-06-01 14:00"),
			clockStep(vienna, "2026-06-01 14:00", "2026-06-01 14:00", "2026-06-01 15:00"),
			clockStep(vienna, "2026-06-01 14:20", "", "2026-06-01 15:00"),
			clockStep(vienna, "2026-06-01 21:30", "2026-06-01 21:00", "2026-06-02 08:00")),
		clockCase("twice-a-day", "8:00 and 19:00, the schedule of a device whose owner has not chosen one. Run late at 9:15, the device carries out 8:00: it shows T2, which reached the post office in the night, while T3, which came at 8:30, waits for 19:00.",
			DefaultSchedule, "2026-06-01 12:00",
			clockStep(vienna, "2026-06-01 12:00", "", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 18:10", "", "2026-06-01 19:00").fetch("T1", "2026-06-01 18:10"),
			clockStep(vienna, "2026-06-01 19:00", "2026-06-01 19:00", "2026-06-02 08:00").showing("T1").delivers("T1"),
			clockStep(vienna, "2026-06-02 09:15", "2026-06-02 08:00", "2026-06-02 19:00").fetch("T2", "2026-06-01 23:30", "T3", "2026-06-02 08:30").showing("T1", "T2").delivers("T2"),
			clockStep(vienna, "2026-06-02 19:00", "2026-06-02 19:00", "2026-06-03 08:00").showing("T1", "T2", "T3").delivers("T3")),
		clockCase("daily", "Once a day at 18:30. A phone that was off for a week has one delivery hour to carry out, not seven: at 10:00 it carries out 18:30 of the day before, which shows D1. D2 reached the post office after that time and waits for 18:30 today.",
			Daily(18*60+30), "2026-06-01 19:00",
			clockStep(vienna, "2026-06-01 19:00", "", "2026-06-02 18:30"),
			clockStep(vienna, "2026-06-09 10:00", "2026-06-08 18:30", "2026-06-09 18:30").fetch("D1", "2026-06-03 12:00", "D2", "2026-06-08 20:00").showing("D1").delivers("D1"),
			clockStep(vienna, "2026-06-09 18:30", "2026-06-09 18:30", "2026-06-10 18:30").showing("D1", "D2").delivers("D2")),
		clockCase("a-new-schedule-applies-forward", "The device takes a schedule whose time today has passed: nothing shows at once. The letter it holds waits for the first time of the new schedule that comes.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 08:00", "2026-06-01 08:00", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 10:00", "", "2026-06-01 19:00").fetch("N1", "2026-06-01 10:00"),
			clockStep(vienna, "2026-06-01 12:30", "", "2026-06-02 12:00").take(Daily(12*60)),
			clockStep(vienna, "2026-06-01 13:00", "", "2026-06-02 12:00"),
			clockStep(vienna, "2026-06-02 12:00", "2026-06-02 12:00", "2026-06-03 12:00").showing("N1").delivers("N1")),
		clockCase("what-was-due-comes-first", "The app was closed at 8:00 and the owner chooses a new schedule on it when it opens at 9:30: the letters that were due at 8:00 by the old schedule show now.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-05-31 20:00", "2026-05-31 19:00", "2026-06-01 08:00"),
			clockStep(vienna, "2026-06-01 09:30", "2026-06-01 08:00", "2026-06-02 07:00").take(Daily(7*60))),
		clockCase("what-was-due-when-the-owner-chose", "Hourly, until the owner chose 18:00 once a day on the phone at 14:30. The Mac was closed from 13:10 and receives the new schedule at 15:08. By the old schedule it carries out only what was due when the owner chose: 14:00, which shows A1, and not 15:00, which no device of the owner had. A2 reached the post office after 14:00 and waits for 18:00, as on the phone.",
			Hourly(8, 21), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 13:10", "2026-06-01 13:00", "2026-06-01 14:00"),
			clockStep(vienna, "2026-06-01 15:08", "2026-06-01 14:00", "2026-06-01 18:00").fetch("A1", "2026-06-01 13:40", "A2", "2026-06-01 14:40").take(Daily(18*60)).chosenAt("2026-06-01 14:30").showing("A1").delivers("A1").shows("2026-06-01 14:00"),
			clockStep(vienna, "2026-06-01 18:00", "2026-06-01 18:00", "2026-06-02 18:00").showing("A1", "A2").delivers("A2")),
		clockCase("an-hour-apart-after-a-new-schedule", "The delivery hour of 19:00 carried out at 19:05, then a new schedule with 19:30: less than an hour after 19:00, so it would come at 20:00. Moving the time again and again never brings a delivery hour sooner than an hour after the time of the last one.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 19:05", "2026-06-01 19:00", "2026-06-01 20:00").take(Twice(8*60, 19*60+30)),
			clockStep(vienna, "2026-06-01 19:40", "", "2026-06-01 20:10").take(Twice(8*60, 20*60+10)),
			clockStep(vienna, "2026-06-01 20:10", "2026-06-01 20:10", "2026-06-02 08:00")),
		clockCase("a-schedule-change-within-an-hour", "Hourly. The device carried out 10:00, and at 10:20 the owner chooses once a day at 10:30. 10:30 is only half an hour after 10:00, so it waits until 11:00 and shows what reached the post office before 10:30: S1. S2 came at 10:40 and waits for 10:30 the next day.",
			Hourly(8, 21), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 10:00", "2026-06-01 10:00", "2026-06-01 11:00"),
			clockStep(vienna, "2026-06-01 10:05", "", "2026-06-01 11:00").fetch("S1", "2026-06-01 10:04"),
			clockStep(vienna, "2026-06-01 10:20", "", "2026-06-01 11:00").take(Daily(10*60+30)),
			clockStep(vienna, "2026-06-01 10:45", "", "2026-06-01 11:00").fetch("S2", "2026-06-01 10:40"),
			clockStep(vienna, "2026-06-01 11:00", "2026-06-01 10:30", "2026-06-02 10:30").showing("S1").delivers("S1"),
			clockStep(vienna, "2026-06-02 10:30", "2026-06-02 10:30", "2026-06-03 10:30").showing("S1", "S2").delivers("S2")),
		clockCase("the-same-schedule-again", "Choosing or receiving the schedule the device has changes nothing.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 12:00", "2026-06-01 08:00", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 19:00", "2026-06-01 19:00", "2026-06-02 08:00").take(Twice(8*60, 19*60))),
		clockCase("trip-west", "Delivered at 19:00 in Vienna, then a flight to New York: 19:00 comes there too, six hours later.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 19:00", "2026-06-01 19:00", "2026-06-02 08:00"),
			clockStep(york, "2026-06-01 15:00", "", "2026-06-01 19:00"),
			clockStep(york, "2026-06-01 19:00", "2026-06-01 19:00", "2026-06-02 08:00")),
		clockCase("trip-east", "From New York to Tokyo: when the phone learns the new zone at 21:00, today's 19:00 has passed there, so it carries it out at once.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(york, "2026-06-01 08:00", "2026-06-01 08:00", "2026-06-01 19:00"),
			clockStep(tokyo, "2026-06-02 21:00", "2026-06-02 19:00", "2026-06-03 08:00")),
		clockCase("half-an-hour-of-zone", "Vienna to Kolkata, half an hour off the hour. The first full hour there, 14:00, is only 30 minutes after the last delivery hour, 10:00 in Vienna, so it waits until an hour after it, 14:30, and shows what reached the post office before 14:00: K1. The next one comes at its own time again, 15:00, an hour after 14:00, and shows K2.",
			Hourly(8, 21), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 10:00", "2026-06-01 10:00", "2026-06-01 11:00"),
			clockStep(kolk, "2026-06-01 13:40", "", "2026-06-01 14:30"),
			clockStep(kolk, "2026-06-01 14:00", "", "2026-06-01 14:30").fetch("K1", "2026-06-01 13:50"),
			clockStep(kolk, "2026-06-01 14:20", "", "2026-06-01 14:30").fetch("K2", "2026-06-01 14:10"),
			clockStep(kolk, "2026-06-01 14:30", "2026-06-01 14:00", "2026-06-01 15:00").showing("K1").delivers("K1"),
			clockStep(kolk, "2026-06-01 15:00", "2026-06-01 15:00", "2026-06-01 16:00").showing("K1", "K2").delivers("K2")),
		clockCase("one-hour-west", "From Vienna to London just after the delivery hour: the same hour comes again an hour later, and letters may show.",
			Daily(12*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 12:00", "2026-06-01 12:00", "2026-06-02 12:00"),
			clockStep(london, "2026-06-01 11:10", "", "2026-06-01 12:00"),
			clockStep(london, "2026-06-01 12:00", "2026-06-01 12:00", "2026-06-02 12:00")),
		clockCase("clocks-go-forward", "Summer time begins in the night of 29 March 2026: the local time of the delivery hour stays, the night is an hour shorter.",
			Twice(8*60, 19*60), "2026-03-27 12:00",
			clockStep(vienna, "2026-03-28 19:00", "2026-03-28 19:00", "2026-03-29 08:00"),
			clockStep(vienna, "2026-03-29 08:00", "2026-03-29 08:00", "2026-03-29 19:00")),
		clockCase("clocks-go-back", "Summer time ends in the night of 25 October 2026.",
			Hourly(6, 22), "2026-10-23 12:00",
			clockStep(vienna, "2026-10-24 22:00", "2026-10-24 22:00", "2026-10-25 06:00"),
			clockStep(vienna, "2026-10-25 06:00", "2026-10-25 06:00", "2026-10-25 07:00")),
		clockCase("clocks-go-forward-by-half-an-hour", "Lord Howe Island moves its clocks by 30 minutes, on 4 October 2026.",
			Hourly(6, 22), "2026-10-02 12:00",
			clockStep(lord, "2026-10-03 22:10", "2026-10-03 22:00", "2026-10-04 06:00"),
			clockStep(lord, "2026-10-04 06:00", "2026-10-04 06:00", "2026-10-04 07:00")),
		clockCase("a-late-run", "Hourly. The phone slept from 21:00 to 8:05. It first fetches, then carries out 8:00: L1, of the night, shows now; L2 reached the post office at 8:02, after 8:00, and waits for 9:00. The next delivery hour is 9:00, as on the owner's other devices, not 9:05. L4 reached the post office before 8:00, but the phone fetched it only at 8:40, after it carried out 8:00: it shows at once and is announced (SYNC.md 7.1).",
			Hourly(8, 21), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 21:00", "2026-06-01 21:00", "2026-06-02 08:00"),
			clockStep(vienna, "2026-06-02 08:05", "2026-06-02 08:00", "2026-06-02 09:00").fetch("L1", "2026-06-01 23:40", "L2", "2026-06-02 08:02").showing("L1").delivers("L1").shows("2026-06-02 08:00"),
			clockStep(vienna, "2026-06-02 08:31", "", "2026-06-02 09:00").fetch("L3", "2026-06-02 08:30").showing("L1"),
			clockStep(vienna, "2026-06-02 08:40", "", "2026-06-02 09:00").fetch("L4", "2026-06-02 07:55").showing("L1", "L4"),
			clockStep(vienna, "2026-06-02 09:00", "2026-06-02 09:00", "2026-06-02 10:00").showing("L1", "L2", "L3", "L4").delivers("L2", "L3")),
		clockCase("two-devices-the-mac-on-time", "The owner's Mac is open and connected, and carries out every delivery hour on time. two-devices-the-phone-late is the owner's phone with the same letters: at each delivery hour both show the same ones.",
			Hourly(8, 21), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 18:00", "2026-06-01 18:00", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 18:20", "", "2026-06-01 19:00").fetch("M1", "2026-06-01 18:20"),
			clockStep(vienna, "2026-06-01 18:50", "", "2026-06-01 19:00").fetch("M2", "2026-06-01 18:50"),
			clockStep(vienna, "2026-06-01 19:00", "2026-06-01 19:00", "2026-06-01 20:00").showing("M1", "M2").delivers("M1", "M2"),
			clockStep(vienna, "2026-06-01 19:10", "", "2026-06-01 20:00").fetch("M3", "2026-06-01 19:10").showing("M1", "M2"),
			clockStep(vienna, "2026-06-01 19:40", "", "2026-06-01 20:00").fetch("M4", "2026-06-01 19:40").showing("M1", "M2"),
			clockStep(vienna, "2026-06-01 20:00", "2026-06-01 20:00", "2026-06-01 21:00").showing("M1", "M2", "M3", "M4").delivers("M3", "M4")),
		clockCase("two-devices-the-phone-late", "The owner's phone, which runs only when the owner opens it, at 18:45, 19:29 and 20:10, and fetches then. It carries out 18:00, 19:00 and 20:00, each late, and shows at each what the Mac of two-devices-the-mac-on-time showed at that hour: M3 reached the post office at 19:10 and waits for 20:00 on both. Its next delivery hour is always the Mac's, not 19:45 or 20:29.",
			Hourly(8, 21), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 18:45", "2026-06-01 18:00", "2026-06-01 19:00").fetch("M1", "2026-06-01 18:20"),
			clockStep(vienna, "2026-06-01 19:29", "2026-06-01 19:00", "2026-06-01 20:00").fetch("M2", "2026-06-01 18:50", "M3", "2026-06-01 19:10").showing("M1", "M2").delivers("M1", "M2"),
			clockStep(vienna, "2026-06-01 20:10", "2026-06-01 20:00", "2026-06-01 21:00").fetch("M4", "2026-06-01 19:40").showing("M1", "M2", "M3", "M4").delivers("M3", "M4")),
		clockCase("a-schedule-received-late", "The owner chose hourly on the phone at 14:30, while the Mac was closed. The Mac opens at 15:08 and receives it: it counts the new times from 14:30, as the phone does, so 15:00 came, and the Mac carries it out when it runs, at once: R1 shows, which reached the post office before 15:00, and from then on any letter that did. R2 came at 15:05 and waits for 16:00, the phone's next delivery hour too.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 13:19", "2026-06-01 08:00", "2026-06-01 19:00").shows("2026-06-01 08:00"),
			clockStep(vienna, "2026-06-01 15:08", "", "2026-06-01 16:00").fetch("R1", "2026-06-01 14:50", "R2", "2026-06-01 15:05").take(Hourly(8, 21)).chosenAt("2026-06-01 14:30").shows("2026-06-01 08:00"),
			clockStep(vienna, "2026-06-01 15:08", "2026-06-01 15:00", "2026-06-01 16:00").showing("R1").delivers("R1").shows("2026-06-01 15:00"),
			clockStep(vienna, "2026-06-01 16:03", "2026-06-01 16:00", "2026-06-01 17:00").showing("R1", "R2").delivers("R2").shows("2026-06-01 16:00")),
		clockCase("a-schedule-chosen-long-ago", "A new device set up at 15:30 receives a schedule the owner chose a week ago: its delivery hours count from 15:30, when it was set up, so none is due at once and no notification comes. But a letter that reached the owner before 15:00 showed on the owner's other devices at 15:00, so it shows here at once, without a notification: it reached the owner before this device was set up.",
			Twice(8*60, 19*60), "2026-06-01 15:30",
			clockStep(vienna, "2026-06-01 15:31", "", "2026-06-01 16:00").fetch("C1", "2026-06-01 14:40", "C2", "2026-06-01 15:10").take(Hourly(8, 21)).chosenAt("2026-05-25 10:00").shows("2026-06-01 15:00").showing("C1"),
			clockStep(vienna, "2026-06-01 16:00", "2026-06-01 16:00", "2026-06-01 17:00").showing("C1", "C2").delivers("C2")),
		clockCase("a-last-from-an-earlier-version", "A Mac updated from a version that kept the moment it carried out its last delivery hour: 18:45, when it ran late. 19:00 is less than an hour after that, so it waits until 19:45, once, and shows what reached the post office before 19:00: U1. From then on its delivery hours are the schedule's: 20:00 shows U2.",
			Hourly(8, 21), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 19:00", "", "2026-06-01 19:45").fetch("U1", "2026-06-01 18:50"),
			clockStep(vienna, "2026-06-01 19:20", "", "2026-06-01 19:45").fetch("U2", "2026-06-01 19:20"),
			clockStep(vienna, "2026-06-01 19:45", "2026-06-01 19:00", "2026-06-01 20:00").showing("U1").delivers("U1"),
			clockStep(vienna, "2026-06-01 20:00", "2026-06-01 20:00", "2026-06-01 21:00").showing("U1", "U2").delivers("U2")).lastAt("2026-06-01 18:45"),
		clockCase("a-clock-set-back-a-little", "The clock was three minutes fast: it carried out 8:00 when the right time was 7:57, and was then set right. last, 8:00, is now in the future by less than an hour and still counts, so neither 8:00 nor 19:00 of the day before comes again.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 08:00", "2026-06-01 08:00", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 07:58", "", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 08:04", "", "2026-06-01 19:00")),
		clockCase("a-clock-that-ran-ahead", "The device's clock was a year ahead when it delivered last, and was then set right: the stored moment lies more than an hour in the future and does not count.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2027-06-01 08:05", "2027-06-01 08:00", "2027-06-01 19:00"),
			clockStep(vienna, "2026-06-01 10:00", "2026-06-01 08:00", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 19:00", "2026-06-01 19:00", "2026-06-02 08:00")),
		clockCase("a-day-waited-the-clocks-go-back", "Once a day at 12:00, and summer time ends in the night: 25 hours lie between two delivery hours. H1 came to the phone at 12:20 and waits for its hour, as any letter the device holds. Then the owner closed the app. Opened at 11:30 the next day, the phone fetches W1, which the post office accepted 24 hours and 25 minutes ago: it shows at once, since the post office may have said that letters wait. W2 waited 23 and a half hours and shows at 12:00, with H1.",
			Daily(12*60), "2026-10-20 13:00",
			clockStep(vienna, "2026-10-24 12:00", "2026-10-24 12:00", "2026-10-25 12:00"),
			clockStep(vienna, "2026-10-24 12:20", "", "2026-10-25 12:00").fetch("H1", "2026-10-24 12:04"),
			clockStep(vienna, "2026-10-25 11:30", "", "2026-10-25 12:00").fetch("W1", "2026-10-24 12:05", "W2", "2026-10-24 13:00").showing("W1"),
			clockStep(vienna, "2026-10-25 12:00", "2026-10-25 12:00", "2026-10-26 12:00").showing("H1", "W1", "W2").delivers("H1", "W2")),
		clockCase("a-day-waited-a-trip-west", "From Vienna to Lisbon with the app closed, in the same night. Opened at 11:45, the phone carries out 12:00 of the day before, which came in Lisbon too: it shows T1. T2 reached the post office 20 minutes after that hour and waited 24 hours and 25 minutes: it shows at once, not at 12:00 today. T3 waits for 12:00.",
			Daily(12*60), "2026-10-20 13:00",
			clockStep(vienna, "2026-10-23 12:00", "2026-10-23 12:00", "2026-10-24 12:00"),
			clockStep("Europe/Lisbon", "2026-10-25 11:45", "2026-10-24 12:00", "2026-10-25 12:00").fetch("T1", "2026-10-24 11:30", "T2", "2026-10-24 12:20", "T3", "2026-10-24 14:00").showing("T1", "T2").delivers("T1"),
			clockStep("Europe/Lisbon", "2026-10-25 12:00", "2026-10-25 12:00", "2026-10-26 12:00").showing("T1", "T2", "T3").delivers("T3")),
		clockCase("a-day-waited-a-schedule-changed-that-morning", "At 7:30 the owner chose 20:00 once a day on the Mac, in place of 8:00. The phone, closed since 8:00 of the day before, opens at 9:00 and receives the new schedule: no delivery hour is due, and the next is 36 hours after the last. S1 waited 24 hours and 50 minutes and shows at once, and so does S2, which waited 24 hours exactly. S3 waited a minute less and waits for 20:00.",
			Daily(8*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 08:00", "2026-06-01 08:00", "2026-06-02 08:00"),
			clockStep(vienna, "2026-06-02 09:00", "", "2026-06-02 20:00").fetch("S1", "2026-06-01 08:10", "S2", "2026-06-01 09:00", "S3", "2026-06-01 09:01").take(Daily(20*60)).chosenAt("2026-06-02 07:30").showing("S1", "S2"),
			clockStep(vienna, "2026-06-02 20:00", "2026-06-02 20:00", "2026-06-03 20:00").showing("S1", "S2", "S3").delivers("S3")),
		clockCase("a-day-waited-a-clock-a-day-slow", "The device's clock is 26 hours slow, and the owner chose 20:00 in place of 8:00 this morning. By the post office's clock Y1 waited 24 hours and 20 minutes: it shows at once, although it seems to come from tomorrow by the device's own clock. Y2 waited 22 hours and 40 minutes and waits for 20:00.",
			Daily(8*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-08 08:00", "2026-06-08 08:00", "2026-06-09 08:00"),
			clockStep(vienna, "2026-06-09 08:40", "", "2026-06-09 20:00").fetchBy("2026-06-10 10:40", "Y1", "2026-06-09 10:20", "Y2", "2026-06-09 12:00").take(Daily(20*60)).chosenAt("2026-06-09 07:30").showing("Y1"),
			clockStep(vienna, "2026-06-09 20:00", "2026-06-09 20:00", "2026-06-10 20:00").showing("Y1", "Y2").delivers("Y2")),
		clockCase("a-day-waited-a-clock-a-day-fast", "The device's clock is 26 hours fast. The post office accepted Z1 an hour ago by its own clock, 27 hours ago by the device's: it waits for 20:00 like any other letter.",
			Daily(20*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-10 20:00", "2026-06-10 20:00", "2026-06-11 20:00"),
			clockStep(vienna, "2026-06-11 12:00", "", "2026-06-11 20:00").fetchBy("2026-06-10 10:00", "Z1", "2026-06-10 09:00"),
			clockStep(vienna, "2026-06-11 20:00", "2026-06-11 20:00", "2026-06-12 20:00").showing("Z1").delivers("Z1")),
	}
	state := func(t Stamp, s Schedule) HexBytes {
		x := NewState()
		x.Settings = &Settings{Schedule: &LWW{T: t, V: s.Encode()}}
		return EncodeState(x)
	}
	none := HexBytes(EncodeState(NewState()))
	newest := func(name, notes string, want *Schedule, states ...HexBytes) {
		v.Newest = append(v.Newest, NewestCase{Name: name, Covers: "6.7", Notes: notes, States: states, Schedule: want})
	}
	newest("never-chosen", "No address has a schedule: the app uses 8:00 and 19:00 and writes nothing.", nil, none, none)
	newest("a-new-address", "A second address was added; it has no schedule of its own.", ptrSch(Daily(1200)), state(at(1), Daily(1200)), none)
	newest("the-newest-of-all-addresses", "Another device changed the schedule, and only the second address has synchronised so far.", ptrSch(Hourly(9, 18)), state(at(1), Daily(1200)), state(at(5), Hourly(9, 18)), state(at(3), Twice(480, 1140)))
	newest("the-same-moment", "Two schedules of the same moment: the larger encoding, as in any register.", ptrSch(Hourly(8, 21)), state(at(1), Daily(1200)), state(at(1), Hourly(8, 21)), state(at(1), Twice(480, 1140)))
	return v
}

// scheduleDecoding: the schedule says nothing the owner cannot choose.
func scheduleDecoding() []DecodeCase {
	t := uint64(VectorTime)
	var out []DecodeCase
	add := func(name string, valid bool, v ...any) {
		out = append(out, DecodeCase{Name: name, What: "item", Valid: valid, Data: enc(map[string]any{
			"kind": KindSettings, "id": "", "value": map[string]any{"schedule": []any{t, v}}})})
	}
	u := func(n int) uint64 { return uint64(n) }
	add("schedule-hourly", true, ScheduleHourly, u(6), u(22))
	add("schedule-hourly-from-5", false, ScheduleHourly, u(5), u(21))
	add("schedule-hourly-to-23", false, ScheduleHourly, u(8), u(23))
	add("schedule-hourly-in-minutes", false, ScheduleHourly, u(480), u(1260))
	add("schedule-hourly-one-hour-only", false, ScheduleHourly, u(8), u(8))
	add("schedule-hourly-over-night", false, ScheduleHourly, u(21), u(8))
	add("schedule-twice-an-hour-apart", true, ScheduleTwice, u(1260), u(1320))
	add("schedule-twice-59-minutes-apart", false, ScheduleTwice, u(1200), u(1259))
	add("schedule-twice-the-same-time", false, ScheduleTwice, u(480), u(480))
	add("schedule-twice-in-the-wrong-order", false, ScheduleTwice, u(1140), u(480))
	add("schedule-twice-before-6", false, ScheduleTwice, u(359), u(1140))
	add("schedule-twice-after-22", false, ScheduleTwice, u(480), u(1321))
	add("schedule-twice-with-three-times", false, ScheduleTwice, u(480), u(720), u(1140))
	add("schedule-daily", true, ScheduleDaily, u(360))
	add("schedule-daily-after-22", false, ScheduleDaily, u(1321))
	add("schedule-daily-twice", false, ScheduleDaily, u(480), u(1140))
	add("schedule-of-an-unknown-kind", false, "weekly", u(480))
	add("schedule-without-a-time", false, ScheduleDaily)
	add("schedule-time-as-text", false, ScheduleDaily, "08:00")
	add("schedule-time-negative", false, ScheduleDaily, int64(-480))
	return out
}
