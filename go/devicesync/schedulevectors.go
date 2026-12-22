package devicesync

import (
	"fmt"
	"slices"
	"time"
)

// ScheduleVectors fix when letters show (SYNC.md 6.7).
type ScheduleVectors struct {
	Description string       `json:"description"`
	Clock       []ClockCase  `json:"clock"`
	Newest      []NewestCase `json:"newest"`
}

// ClockCase is one device's delivery hours over a few days.
type ClockCase struct {
	Name   string `json:"name"`
	Covers string `json:"covers"`
	Notes  string `json:"notes"`
	// The device starts with this schedule, chosen and taken at Since.
	Schedule Schedule    `json:"schedule"`
	Since    Stamp       `json:"since"`
	Steps    []ClockStep `json:"steps"`
}

// ClockStep is the app running at one moment.
type ClockStep struct {
	// Local is Now as the device's clock shows it, for reading.
	Local string `json:"local"`
	Now   Stamp  `json:"now"`
	Zone  string `json:"zone"`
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
}

// DeliveryHours are the outputs of one run.
type DeliveryHours struct {
	// Due is the delivery hour carried out now, as the moment it came, 0
	// for none.
	Due Stamp `json:"due"`
	// Next is the moment the next delivery hour comes.
	Next Stamp `json:"next"`
	// ShowsBefore: after the run, a letter that reached the owner before
	// this moment shows at once (SYNC.md 7.1); 0 for none.
	ShowsBefore Stamp `json:"shows_before"`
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

func runClock(c ClockCase) ([]DeliveryHours, error) {
	clock := Clock{Schedule: c.Schedule, Since: c.Since, Chosen: c.Since}
	var out []DeliveryHours
	for i, s := range c.Steps {
		loc, err := time.LoadLocation(s.Zone)
		if err != nil {
			return nil, fmt.Errorf("step %d: %w", i, err)
		}
		sch := clock.Schedule
		if s.Take != nil {
			sch = *s.Take
		}
		chosen := s.Now
		if s.Chosen != nil {
			chosen = *s.Chosen
		}
		due := clock.Take(s.Now, loc, sch, chosen)
		out = append(out, DeliveryHours{Due: due, Next: clock.Next(s.Now, loc), ShowsBefore: clock.ShowsBefore(s.Now, loc)})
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
		}
	}
	for _, c := range v.Newest {
		if !sameSchedule(c.Schedule, newest[c.Name]) {
			errs = append(errs, fmt.Errorf("newest %s: %v, want %v", c.Name, newest[c.Name], c.Schedule))
		}
	}
	return errs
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
		if got := r.Schedule[c.Name]; !slices.Equal(got, want) {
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

func clockCase(name, notes string, sch Schedule, since string, steps ...ClockStep) ClockCase {
	return ClockCase{Name: name, Covers: "6.7", Notes: notes, Schedule: sch, Since: localStamp(steps[0].Zone, since), Steps: steps}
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
	v := ScheduleVectors{Description: "SYNC.md 6.7: when letters show. clock: one device starts with schedule, taken at since, and no delivery hour carried out yet. At each step the app runs at now, with the device's clocks in zone: it carries out the delivery hour that came since its last run (due: the moment it came, 0 for none), then takes the new schedule if there is one (take); next is the moment the next delivery hour comes. The *_local fields are the same moments as the device's clock shows them. newest: the states of the addresses one app holds, and the one schedule the app uses."}
	v.Clock = []ClockCase{
		clockCase("hourly-on-the-hour", "Every hour from 8:00 to 21:00. Letters of the night wait for 8:00. An app that did not run for hours carries out only the last delivery hour, at 13:20, and the next one comes an hour after that.",
			Hourly(8, 21), "2026-06-01 07:10",
			clockStep(vienna, "2026-06-01 07:10", "", "2026-06-01 08:00"),
			clockStep(vienna, "2026-06-01 08:00", "2026-06-01 08:00", "2026-06-01 09:00"),
			clockStep(vienna, "2026-06-01 08:59", "", "2026-06-01 09:00"),
			clockStep(vienna, "2026-06-01 13:20", "2026-06-01 13:00", "2026-06-01 14:20"),
			clockStep(vienna, "2026-06-01 14:00", "", "2026-06-01 14:20"),
			clockStep(vienna, "2026-06-01 14:20", "2026-06-01 14:20", "2026-06-01 15:20"),
			clockStep(vienna, "2026-06-01 21:30", "2026-06-01 21:00", "2026-06-02 08:00")),
		clockCase("twice-a-day", "8:00 and 19:00, the schedule of a device whose owner has not chosen one.",
			DefaultSchedule, "2026-06-01 12:00",
			clockStep(vienna, "2026-06-01 12:00", "", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 19:00", "2026-06-01 19:00", "2026-06-02 08:00"),
			clockStep(vienna, "2026-06-02 09:15", "2026-06-02 08:00", "2026-06-02 19:00")),
		clockCase("daily", "Once a day at 18:30. A phone that was off for a week has one delivery hour to carry out, not seven.",
			Daily(18*60+30), "2026-06-01 19:00",
			clockStep(vienna, "2026-06-01 19:00", "", "2026-06-02 18:30"),
			clockStep(vienna, "2026-06-09 10:00", "2026-06-08 18:30", "2026-06-09 18:30")),
		clockCase("a-new-schedule-applies-forward", "The device takes a schedule whose time today has passed: nothing shows at once. The letters it holds wait for the first time of the new schedule that comes.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 08:00", "2026-06-01 08:00", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 12:30", "", "2026-06-02 12:00").take(Daily(12*60)),
			clockStep(vienna, "2026-06-01 13:00", "", "2026-06-02 12:00"),
			clockStep(vienna, "2026-06-02 12:00", "2026-06-02 12:00", "2026-06-03 12:00")),
		clockCase("what-was-due-comes-first", "The app was closed at 8:00 and receives the new schedule when it opens at 9:30: the letters that were due at 8:00 by the old schedule show now.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-05-31 20:00", "2026-05-31 19:00", "2026-06-01 08:00"),
			clockStep(vienna, "2026-06-01 09:30", "2026-06-01 08:00", "2026-06-02 07:00").take(Daily(7*60))),
		clockCase("an-hour-apart-after-a-new-schedule", "The delivery hour of 19:00 carried out at 19:05, then a new schedule with 19:30: less than an hour after that, so it comes an hour after it, at 20:05. Moving the time again and again never brings letters more often than hourly.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 19:05", "2026-06-01 19:00", "2026-06-01 20:05").take(Twice(8*60, 19*60+30)),
			clockStep(vienna, "2026-06-01 19:40", "", "2026-06-01 20:10").take(Twice(8*60, 20*60+10)),
			clockStep(vienna, "2026-06-01 20:10", "2026-06-01 20:10", "2026-06-02 08:00")),
		clockCase("the-same-schedule-again", "Choosing or receiving the schedule the device has changes nothing.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 12:00", "2026-06-01 08:00", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 19:00", "2026-06-01 19:00", "2026-06-02 08:00").take(Twice(8*60, 19*60))),
		clockCase("trip-west", "Delivered at 19:00 in Vienna, then a flight to New York: 19:00 comes there too, six hours later.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 19:00", "2026-06-01 19:00", "2026-06-02 08:00"),
			clockStep(york, "2026-06-01 15:00", "", "2026-06-01 19:00"),
			clockStep(york, "2026-06-01 19:00", "2026-06-01 19:00", "2026-06-02 08:00")),
		clockCase("trip-east", "From New York to Tokyo: when the phone learns the new zone at 21:00, today's 19:00 has passed there, so its letters show at once.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(york, "2026-06-01 08:00", "2026-06-01 08:00", "2026-06-01 19:00"),
			clockStep(tokyo, "2026-06-02 21:00", "2026-06-02 19:00", "2026-06-03 08:00")),
		clockCase("half-an-hour-of-zone", "Vienna to Kolkata, half an hour off the hour: the first full hour there comes 30 minutes after the last delivery hour, so it waits until an hour after it.",
			Hourly(8, 21), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 10:00", "2026-06-01 10:00", "2026-06-01 11:00"),
			clockStep(kolk, "2026-06-01 13:40", "", "2026-06-01 14:30"),
			clockStep(kolk, "2026-06-01 14:00", "", "2026-06-01 14:30"),
			clockStep(kolk, "2026-06-01 14:30", "2026-06-01 14:30", "2026-06-01 15:30")),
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
		clockCase("a-late-run", "The phone slept from 19:01 to 8:05. It first fetches and synchronises, then carries out 8:00, so the letters of the night show now, and the next delivery hour is 19:00.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 19:01", "2026-06-01 19:00", "2026-06-02 08:00"),
			clockStep(vienna, "2026-06-02 08:05", "2026-06-02 08:00", "2026-06-02 19:00")),
		clockCase("a-schedule-received-late", "The owner chose hourly on the phone at 14:30, while the Mac was closed. The Mac opens at 15:08 and receives it: it counts the new times from 14:30, as the phone does, so 15:00 came and is carried out at once, and every letter that reached the owner before 15:00 shows. At 16:03 the next delivery hour is 16:08, an hour after the last one, but letters that came before 16:00 show already, as on the phone.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 13:19", "2026-06-01 08:00", "2026-06-01 19:00").shows("2026-06-01 13:19"),
			clockStep(vienna, "2026-06-01 15:08", "", "2026-06-01 16:00").take(Hourly(8, 21)).chosenAt("2026-06-01 14:30").shows("2026-06-01 15:00"),
			clockStep(vienna, "2026-06-01 15:08", "2026-06-01 15:00", "2026-06-01 16:08").shows("2026-06-01 15:08"),
			clockStep(vienna, "2026-06-01 16:03", "", "2026-06-01 16:08").shows("2026-06-01 16:00")),
		clockCase("a-schedule-chosen-long-ago", "A new device set up at 15:30 receives a schedule the owner chose a week ago: its delivery hours count from 15:30, when it was set up, so none is due at once. But a letter that reached the owner before 15:00 showed on the owner's other devices at 15:00, so it shows here at once.",
			Twice(8*60, 19*60), "2026-06-01 15:30",
			clockStep(vienna, "2026-06-01 15:31", "", "2026-06-01 16:00").take(Hourly(8, 21)).chosenAt("2026-05-25 10:00").shows("2026-06-01 15:00")),
		clockCase("a-clock-set-back-a-little", "The clock was three minutes fast at the delivery hour and was then set right: the moment stored is in the future by less than an hour and still counts, so 8:00 does not come again.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2026-06-01 08:03", "2026-06-01 08:00", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 08:01", "", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 08:04", "", "2026-06-01 19:00")),
		clockCase("a-clock-that-ran-ahead", "The device's clock was a year ahead when it delivered last, and was then set right: the stored moment lies more than an hour in the future and does not count.",
			Twice(8*60, 19*60), "2026-05-30 12:00",
			clockStep(vienna, "2027-06-01 08:05", "2027-06-01 08:00", "2027-06-01 19:00"),
			clockStep(vienna, "2026-06-01 10:00", "2026-06-01 08:00", "2026-06-01 19:00"),
			clockStep(vienna, "2026-06-01 19:00", "2026-06-01 19:00", "2026-06-02 08:00")),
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
