package devicesync

import (
	"encoding/json"
	"math/rand/v2"
	"testing"
	"time"
)

// Whatever schedules, trips and pauses come, delivery hours come in the
// daytime of the place the device is in, at a time of the schedule or an
// hour after the last one, never more often than once an hour and never
// in the future, and the next one is never more than two days away.
func TestDeliveryHours(t *testing.T) {
	var zones []*time.Location
	for _, z := range []string{"Europe/Vienna", "America/New_York", "Asia/Kolkata", "Australia/Lord_Howe", "Asia/Kathmandu", "Pacific/Kiritimati", "Pacific/Pago_Pago", "America/St_Johns", "UTC"} {
		loc, err := time.LoadLocation(z)
		if err != nil {
			t.Fatal(err)
		}
		zones = append(zones, loc)
	}
	for seed := range uint64(trials(t, 300, 60)) {
		r := rand.New(rand.NewPCG(seed, 7))
		now := VectorTime + Stamp(r.Int64N(365*24*60*60_000))
		loc := pick(r, zones)
		c := Clock{Schedule: randSchedule(r), Since: now}
		var last Stamp // the moment of the last delivery
		check := func(due Stamp, was Schedule) {
			if due == 0 {
				return
			}
			if due > now || last > 0 && now < last-last%60_000+DeliveryGap*60_000 {
				t.Fatalf("seed %d: delivery hour %d carried out at %d, the last at %d", seed, due, now, last)
			}
			at := time.UnixMilli(int64(due)).In(loc)
			ok := false
			for _, m := range was.Minutes() {
				minute := uint64(at.Hour()*60 + at.Minute())
				ok = ok || minute == m || last > 0 && minute > m && minute <= m+DeliveryGap && due == last-last%60_000+DeliveryGap*60_000
			}
			if !ok || at.Hour() < FirstHour || at.Hour() > LastHour+1 {
				t.Fatalf("seed %d: %v delivered at %v", seed, was, at)
			}
			last = now
		}
		for range 200 {
			now += Stamp(r.Int64N(pick(r, []int64{5, 60, 600, 3 * 24 * 60})*60_000 + 1))
			if r.IntN(10) == 0 {
				loc = pick(r, zones)
			}
			was := c.Schedule
			if r.IntN(10) == 0 {
				// Chosen here now, or on another device up to a day ago.
				chosen := now
				if r.IntN(2) == 0 {
					chosen -= Stamp(r.Int64N(24 * 60 * 60_000))
				}
				check(c.Take(now, loc, randSchedule(r), chosen), was)
			} else {
				check(c.Run(now, loc), was)
			}
			if sb := c.ShowsBefore(now, loc); sb > now || sb < stored(c.Last, now) {
				t.Fatalf("seed %d: shows before %d at %d, last %d", seed, sb, now, c.Last)
			}
			next := c.Next(now, loc)
			if next <= now || next > now+49*60*60_000 || last > 0 && next < last-last%60_000+DeliveryGap*60_000 {
				t.Fatalf("seed %d: next %d after %d, last %d", seed, next, now, last)
			}
			// Running at the next hour carries it out.
			if d := c; d.Run(next, loc) != next {
				t.Fatalf("seed %d: the next hour %d does not come", seed, next)
			}
		}
	}
}

func TestScheduleForms(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	for range 2000 {
		s := randSchedule(r)
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		back, err := ParseSchedule(s.Encode())
		if err != nil || !back.Equal(s) {
			t.Fatalf("%v: %v %v", s, back, err)
		}
		js, _ := json.Marshal(s)
		var j Schedule
		if err := json.Unmarshal(js, &j); err != nil || !j.Equal(s) {
			t.Fatalf("%s: %v %v", js, j, err)
		}
	}
	// A schedule the owner cannot choose is never written.
	d := NewReplica()
	for _, s := range []Schedule{{}, {Kind: "weekly", Times: []uint64{480}}, Hourly(5, 21), Hourly(8, 8), Twice(480, 539), Twice(1140, 480), Daily(1321), {Kind: ScheduleDaily}} {
		d.SetSchedule(VectorTime, s)
	}
	if d.State.Settings != nil {
		t.Fatal("an invalid schedule was written")
	}
}

func zone(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func localAt(loc *time.Location, month time.Month, day, hour, minute, second int) Stamp {
	return Stamp(time.Date(2027, month, day, hour, minute, second, 0, loc).UnixMilli())
}

// A phone that slept through 8:00 and runs at 8:05 fetches first and then
// carries the hour out, so the letters of the night show now, not at
// 19:00. A letter fetched after that waits for 19:00.
func TestLateRunShowsTheNight(t *testing.T) {
	loc := zone(t, "Europe/Bratislava")
	c := Clock{Schedule: DefaultSchedule, Since: localAt(loc, 3, 1, 12, 0, 0)}
	d := NewReplica()
	if c.Run(localAt(loc, 3, 1, 19, 1, 0), loc) == 0 {
		t.Fatal("19:00 did not come")
	}
	d.Deliver(0)
	kA := testKey("alice")
	now := localAt(loc, 3, 2, 8, 5, 0)
	due := c.Due(now, loc)
	if due != localAt(loc, 3, 2, 8, 0, 0) {
		t.Fatalf("due at 8:05: %d", due)
	}
	// The fetch: the letters of the night.
	d.ReceiveLetter(now+1000, vEnv("N1"), letterHead(t, alice, kA, 1, "N1"))
	d.Hidden[vEnv("N1")] = true
	if c.Run(now, loc) != due {
		t.Fatal("the hour was not carried out")
	}
	d.Deliver(0)
	if _, ok := d.View().Letter(vEnv("N1")); !ok {
		t.Fatal("a letter of the night waits")
	}
	if next := c.Next(now+60_000, loc); next != localAt(loc, 3, 2, 19, 0, 0) {
		t.Fatalf("next after 8:06: %d", next)
	}
}

// A clock three minutes fast at the delivery hour, then set right: the
// hour does not come again, nor does the one before it.
func TestClockSetBackDeliversNothingTwice(t *testing.T) {
	loc := zone(t, "Europe/Bratislava")
	c := Clock{Schedule: DefaultSchedule, Since: localAt(loc, 3, 1, 12, 0, 0)}
	c.Run(localAt(loc, 3, 1, 19, 1, 0), loc)
	if c.Run(localAt(loc, 3, 2, 8, 1, 0), loc) == 0 {
		t.Fatal("8:00 did not come")
	}
	for _, now := range []Stamp{localAt(loc, 3, 2, 7, 59, 0), localAt(loc, 3, 2, 8, 0, 30)} {
		if due := c.Run(now, loc); due != 0 {
			t.Fatalf("delivery hour %d again at %d", due, now)
		}
		if next := c.Next(now, loc); next != localAt(loc, 3, 2, 19, 0, 0) {
			t.Fatalf("next %d at %d", next, now)
		}
	}
}

// Changing the time zone over and over never brings letters more often
// than once an hour.
func TestZoneChangesBringNoExtraDelivery(t *testing.T) {
	home, far := zone(t, "Europe/Vienna"), zone(t, "Asia/Kolkata")
	c := Clock{Schedule: Hourly(8, 21), Since: localAt(home, 3, 1, 12, 0, 0)}
	if c.Run(localAt(home, 3, 2, 8, 1, 0), home) == 0 {
		t.Fatal("8:00 did not come")
	}
	// 8:30 in Vienna is 13:00 in Kolkata.
	if due := c.Run(localAt(home, 3, 2, 8, 30, 0), far); due != 0 {
		t.Fatalf("a delivery 29 minutes after the last: %d", due)
	}
	if next := c.Next(localAt(home, 3, 2, 8, 30, 0), far); next != localAt(home, 3, 2, 9, 1, 0) {
		t.Fatalf("next %d", next)
	}
	if due := c.Run(localAt(home, 3, 2, 8, 50, 0), home); due != 0 {
		t.Fatalf("back home: a delivery 49 minutes after the last: %d", due)
	}
}
