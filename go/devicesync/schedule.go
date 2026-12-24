package devicesync

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// Kinds of schedules.
const (
	ScheduleHourly = "hourly"
	ScheduleTwice  = "twice"
	ScheduleDaily  = "daily"
)

// Bounds of delivery times (SYNC.md 6.7): in the daytime, at least an hour
// apart.
const (
	// FirstHour and LastHour bound the hours of an hourly schedule.
	FirstHour = 6
	LastHour  = 22
	// FirstMinute and LastMinute bound the minutes of the local day of the
	// other schedules: 6:00 and 22:00.
	FirstMinute = FirstHour * 60
	LastMinute  = LastHour * 60
	// DeliveryGap is the least time between two delivery hours, in minutes.
	DeliveryGap = 60
)

// WaitedLong is how long ago the post office accepted a letter, by its own
// clock, for the letter to show as soon as a device takes it from there,
// without waiting for a delivery hour (SYNC.md 6.7 step 7), in milliseconds.
const WaitedLong Stamp = 24 * 60 * 60_000

// Schedule is the delivery hour the owner chose (SYNC.md 6.7), in one of
// three forms, in CBOR and in JSON:
//
//	["hourly", first, last]   hours of the local day
//	["twice", first, second]  minutes of the local day
//	["daily", at]             minute of the local day
type Schedule struct {
	Kind  string
	Times []uint64
}

// Hourly delivers on the hour, from the first hour to the last.
func Hourly(first, last uint64) Schedule { return Schedule{ScheduleHourly, []uint64{first, last}} }

// Twice delivers at two minutes of the local day.
func Twice(first, second uint64) Schedule { return Schedule{ScheduleTwice, []uint64{first, second}} }

// Daily delivers at one minute of the local day.
func Daily(at uint64) Schedule { return Schedule{ScheduleDaily, []uint64{at}} }

// DefaultSchedule holds while the owner has not chosen: 8:00 and 19:00. A
// device never writes it unless the owner chose it.
var DefaultSchedule = Twice(8*60, 19*60)

// Validate returns why a schedule says something the owner cannot choose,
// or nil. Such a schedule is malformed: it is never written and rejected
// when it arrives.
func (s Schedule) Validate() error {
	n, lo, hi := 2, uint64(FirstMinute), uint64(LastMinute)
	switch s.Kind {
	case ScheduleHourly:
		lo, hi = FirstHour, LastHour
	case ScheduleTwice:
	case ScheduleDaily:
		n = 1
	default:
		return fmt.Errorf("schedule: unknown kind %q", s.Kind)
	}
	if len(s.Times) != n {
		return fmt.Errorf("schedule: %s has %d times, not %d", s.Kind, len(s.Times), n)
	}
	for _, t := range s.Times {
		if t < lo || t > hi {
			return fmt.Errorf("schedule: %s time %d is not in %d to %d", s.Kind, t, lo, hi)
		}
	}
	switch {
	case s.Kind == ScheduleHourly && s.Times[0] >= s.Times[1]:
		return fmt.Errorf("schedule: the first hour %d is not before the last %d", s.Times[0], s.Times[1])
	case s.Kind == ScheduleTwice && s.Times[0]+DeliveryGap > s.Times[1]:
		return fmt.Errorf("schedule: %d and %d are not in order and an hour apart", s.Times[0], s.Times[1])
	}
	return nil
}

// Equal tells whether two schedules are the same choice.
func (s Schedule) Equal(o Schedule) bool { return s.Kind == o.Kind && slices.Equal(s.Times, o.Times) }

func (s Schedule) tree() []any {
	out := []any{s.Kind}
	for _, t := range s.Times {
		out = append(out, t)
	}
	return out
}

// parseSchedule reads a decoded schedule.
func parseSchedule(v any) (Schedule, error) {
	a, err := asArray(v, "schedule", 2, 3)
	if err != nil {
		return Schedule{}, err
	}
	var s Schedule
	if s.Kind, err = asText(a[0], "schedule kind", MaxShortText); err != nil {
		return Schedule{}, err
	}
	for _, x := range a[1:] {
		t, err := asUint(x, "schedule time", LastMinute)
		if err != nil {
			return Schedule{}, err
		}
		s.Times = append(s.Times, t)
	}
	if err := s.Validate(); err != nil {
		return Schedule{}, malformed("%v", err)
	}
	return s, nil
}

// Encode is the schedule in deterministic CBOR.
func (s Schedule) Encode() []byte { return enc(s.tree()) }

// ParseSchedule reads an encoded schedule.
func ParseSchedule(b []byte) (Schedule, error) {
	v, err := decodeTree(b)
	if err != nil {
		return Schedule{}, err
	}
	return parseSchedule(v)
}

func (s Schedule) MarshalJSON() ([]byte, error) { return json.Marshal(s.tree()) }

func (s *Schedule) UnmarshalJSON(b []byte) error {
	var a []any
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	if len(a) == 0 {
		return fmt.Errorf("schedule: empty")
	}
	var out Schedule
	for i, x := range a {
		switch y := x.(type) {
		case string:
			if i > 0 {
				return fmt.Errorf("schedule: %q is not a time", y)
			}
			out.Kind = y
		case float64:
			if i == 0 || y < 0 || y != float64(uint64(y)) {
				return fmt.Errorf("schedule: %v in place %d", y, i)
			}
			out.Times = append(out.Times, uint64(y))
		default:
			return fmt.Errorf("schedule: value of type %T", x)
		}
	}
	*s = out
	return nil
}

// Minutes are the delivery times of one local day, in minutes of the day.
func (s Schedule) Minutes() []uint64 {
	if s.Kind != ScheduleHourly {
		return slices.Clone(s.Times)
	}
	var out []uint64
	for h := s.Times[0]; h <= s.Times[1]; h++ {
		out = append(out, h*60)
	}
	return out
}

// localInstant is the instant at which the clocks of loc show the given
// minute of the local day y-m-d: the first one if the time comes twice,
// false if the clocks skip it.
func localInstant(loc *time.Location, y int, m time.Month, d, minute int) (time.Time, bool) {
	// The local time read as if it were UTC, then shifted by each offset
	// in use around it.
	utc := time.Date(y, m, d, 0, minute, 0, 0, time.UTC)
	_, before := utc.Add(-26 * time.Hour).In(loc).Zone()
	_, after := utc.Add(26 * time.Hour).In(loc).Zone()
	var first time.Time
	found := false
	for _, off := range []int{before, after} {
		t := utc.Add(-time.Duration(off) * time.Second)
		if _, o := t.In(loc).Zone(); o == off && (!found || t.Before(first)) {
			first, found = t, true
		}
	}
	return first, found
}

// hours are the delivery hours of s in loc from two local days before now
// to two days after, in order.
func (s Schedule) hours(now Stamp, loc *time.Location) []Stamp {
	t := time.UnixMilli(int64(now)).In(loc)
	var out []Stamp
	for day := -2; day <= 2; day++ {
		d := time.Date(t.Year(), t.Month(), t.Day()+day, 12, 0, 0, 0, time.UTC)
		for _, m := range s.Minutes() {
			if h, ok := localInstant(loc, d.Year(), d.Month(), d.Day(), int(m)); ok {
				out = append(out, Stamp(h.UnixMilli()))
			}
		}
	}
	slices.Sort(out)
	return out
}

// Clock is what one device keeps to find its delivery hours (SYNC.md 6.7).
// It is local: no other device learns it.
type Clock struct {
	Schedule Schedule
	// Since is when this device took the schedule; a time of the new
	// schedule that had passed by then is no delivery hour.
	Since Stamp
	// Last is the time of the schedule of the last delivery hour this
	// device carried out, such as 9:00, not the moment it carried it out:
	// a late run shifts nothing, so the owner's devices in one time zone
	// have the same delivery hours. 0 before the first. A device that
	// updates from a version that kept the moment keeps it; its next
	// delivery hour sets a time of the schedule.
	Last Stamp
	// Chosen is when the owner chose Schedule, the stamp of its register,
	// on any device; 0 if the owner never chose one.
	Chosen Stamp
}

// stored is a moment the clock keeps, as it counts at now. One up to an
// hour later than now comes from a clock set back a little after it was
// written, and holds, so a delivery hour does not come twice. One later
// still comes from a clock that ran ahead and counts as not set, or no
// letter would show before that clock's time comes.
func stored(t, now Stamp) Stamp {
	if t > now+DeliveryGap*60_000 {
		return 0
	}
	return t
}

// comes is when h, a time of the schedule, is a delivery hour, or 0 if it
// is none: h must be later than since and than the time of the last
// delivery hour, and it comes no sooner than an hour after that time. The
// hour is measured between times of the schedule, so a time that waits
// shifts none after it.
func (c Clock) comes(h, now Stamp) Stamp {
	since, last := stored(c.Since, now), stored(c.Last, now)
	switch {
	case h <= since || h <= last:
		return 0
	case last == 0:
		return h
	}
	return max(h, last+DeliveryGap*60_000)
}

// due is the latest time of the schedule whose delivery hour came by
// until and was not carried out, or 0. The clock counts what it keeps as
// at now (stored).
func (c Clock) due(now, until Stamp, loc *time.Location) Stamp {
	var due Stamp
	for _, h := range c.Schedule.hours(until, loc) {
		if at := c.comes(h, now); at > 0 && at <= until {
			due = max(due, h)
		}
	}
	return due
}

// Due is the delivery hour that has come by now and that the device has
// not carried out yet, as its time of the schedule, or 0. It came at that
// time, or an hour after Last if that is later.
func (c Clock) Due(now Stamp, loc *time.Location) Stamp { return c.due(now, now, loc) }

// Run carries out the delivery hour that is due at now, if any, and
// returns its time of the schedule, which becomes Last, or 0. The app runs
// it when it starts, when it wakes and when the clock or the time zone
// changes: if Due finds an hour due, it first fetches and synchronises,
// then calls Run, and then shows what reached the owner before the time
// Run returns (Replica.Deliver).
func (c *Clock) Run(now Stamp, loc *time.Location) Stamp {
	due := c.Due(now, loc)
	if due > 0 {
		c.Last = due
	}
	return due
}

// Take makes sch the schedule, chosen here or received, after carrying
// out what was due by the old one when the owner chose sch, and returns
// the time of the schedule of that delivery hour, or 0. chosen is when the
// owner chose it, the stamp of its register: a device that receives a
// schedule late carries out by the old schedule no time after it, and
// counts the new times from then, as the device it was chosen on does, but
// never from before it took the schedule it follows, nor from later than
// now. A schedule equal to the one the clock follows changes nothing: Take
// is then Run.
func (c *Clock) Take(now Stamp, loc *time.Location, sch Schedule, chosen Stamp) Stamp {
	if c.Schedule.Equal(sch) {
		return c.Run(now, loc)
	}
	from := min(chosen, now)
	due := c.due(now, from, loc)
	if due > 0 {
		c.Last = due
	}
	c.Schedule, c.Since, c.Chosen = sch, max(stored(c.Since, now), from), from
	return due
}

// ShowsBefore is the moment before which a letter that reached the owner
// shows at once on this device, without waiting for its next delivery
// hour (SYNC.md 6.7 step 7, 7.1): Last, the time of the last delivery hour
// it carried out, or, if later, the latest time of the schedule that came
// after the owner chose it but not after Since. That is a time this device
// was not set up for, or followed another schedule at, so it delivered
// nothing then while the owner's other devices did. 0: none.
func (c Clock) ShowsBefore(now Stamp, loc *time.Location) Stamp {
	chosen, until, at := min(c.Chosen, now), min(stored(c.Since, now), now), stored(c.Last, now)
	for _, h := range c.Schedule.hours(now, loc) {
		if h > chosen && h <= until {
			at = max(at, h)
		}
	}
	return at
}

// Next is the first delivery hour after now.
func (c Clock) Next(now Stamp, loc *time.Location) Stamp {
	var next Stamp
	for _, h := range c.Schedule.hours(now, loc) {
		if at := c.comes(h, now); at > now && (next == 0 || at < next) {
			next = at
		}
	}
	return next
}

// NewestSchedule is the one schedule of an app that holds several
// addresses: of the schedules in their settings the newest, by the rule of
// any register. Nil: the owner never chose one.
func NewestSchedule(settings ...*Settings) *LWW {
	var out *LWW
	for _, s := range settings {
		if s != nil {
			out = joinLWW(out, s.Schedule)
		}
	}
	return out
}
