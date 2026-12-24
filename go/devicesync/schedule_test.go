package devicesync

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// Whatever schedules, trips and pauses come, a delivery hour is a time of
// the schedule in the daytime of the place the device is in, later than
// the one before it. It is carried out no sooner than it comes, and no
// sooner than an hour after the time of the one before it, and it becomes
// last. A new schedule taken late carries out by the old one nothing the
// owner had already replaced. The next delivery hour is never more than
// two days away, and running then carries it out.
func TestDeliveryHours(t *testing.T) {
	var zones []*time.Location
	for _, z := range []string{"Europe/Vienna", "America/New_York", "Asia/Kolkata", "Australia/Lord_Howe", "Asia/Kathmandu", "Pacific/Kiritimati", "Pacific/Pago_Pago", "America/St_Johns", "UTC"} {
		loc, err := time.LoadLocation(z)
		if err != nil {
			t.Fatal(err)
		}
		zones = append(zones, loc)
	}
	const gap = DeliveryGap * 60_000
	for seed := range uint64(trials(t, 300, 60)) {
		r := rand.New(rand.NewPCG(seed, 7))
		now := VectorTime + Stamp(r.Int64N(365*24*60*60_000))
		loc := pick(r, zones)
		c := Clock{Schedule: randSchedule(r), Since: now}
		check := func(prev Clock, due Stamp, was Schedule) {
			if due == 0 {
				if c.Last != prev.Last {
					t.Fatalf("seed %d: last moved from %d to %d without a delivery hour", seed, prev.Last, c.Last)
				}
				return
			}
			if due > now || due <= prev.Last || due <= prev.Since || prev.Last > 0 && now < prev.Last+gap {
				t.Fatalf("seed %d: delivery hour %d carried out at %d, the last at %d, since %d", seed, due, now, prev.Last, prev.Since)
			}
			if c.Last != due {
				t.Fatalf("seed %d: last %d after carrying out %d", seed, c.Last, due)
			}
			at := time.UnixMilli(int64(due)).In(loc)
			if !slices.Contains(was.Minutes(), uint64(at.Hour()*60+at.Minute())) || at.Second() != 0 || at.Nanosecond() != 0 {
				t.Fatalf("seed %d: %v delivered at %v", seed, was, at)
			}
		}
		for range 200 {
			now += Stamp(r.Int64N(pick(r, []int64{5, 60, 600, 3 * 24 * 60})*60_000 + 1))
			if r.IntN(10) == 0 {
				loc = pick(r, zones)
			}
			prev, was := c, c.Schedule
			if r.IntN(10) == 0 {
				// Chosen here now, or on another device up to a day ago.
				chosen := now
				if r.IntN(2) == 0 {
					chosen -= Stamp(r.Int64N(24 * 60 * 60_000))
				}
				sch := randSchedule(r)
				due := c.Take(now, loc, sch, chosen)
				check(prev, due, was)
				if !was.Equal(sch) && due > chosen {
					t.Fatalf("seed %d: by the old schedule %d carried out, after the owner chose another at %d", seed, due, chosen)
				}
			} else {
				check(prev, c.Run(now, loc), was)
			}
			if sb := c.ShowsBefore(now, loc); sb > now || sb < stored(c.Last, now) {
				t.Fatalf("seed %d: shows before %d at %d, last %d", seed, sb, now, c.Last)
			}
			next := c.Next(now, loc)
			if next <= now || next > now+49*60*60_000 || c.Last > 0 && next < c.Last+gap {
				t.Fatalf("seed %d: next %d after %d, last %d", seed, next, now, c.Last)
			}
			// Running at the next hour carries it out: it is a time of the
			// schedule, or one that waited until an hour after the last.
			if d := c; d.Run(next, loc) == 0 || d.Last != next && next != c.Last+gap {
				t.Fatalf("seed %d: the next hour %d does not come, or not as %d", seed, next, d.Last)
			}
		}
	}
}

// A device that runs late, at random moments, has the same delivery hours
// as one that runs at every one of them, and shows the same letters: what
// reached the post office before the time of its last delivery hour. So
// does it when the owner chooses another schedule on the device that runs
// on time and the late one receives it at its next run.
func TestLateDeviceAgrees(t *testing.T) {
	zones := []string{"Europe/Vienna", "America/New_York", "Asia/Kolkata", "Australia/Lord_Howe", "UTC"}
	lateRuns, held := 0, 0
	for seed := range uint64(trials(t, 100, 30)) {
		r := rand.New(rand.NewPCG(seed, 11))
		loc := zone(t, pick(r, zones))
		start := VectorTime + Stamp(r.Int64N(365*24*60*60_000))
		end := start + 6*day
		sch, changed := randSchedule(r), randSchedule(r)
		chosen := start + Stamp(r.Int64N(int64(5*day)))
		schedule := func(now Stamp) (Schedule, Stamp) {
			if now >= chosen {
				return changed, chosen
			}
			return sch, start
		}
		var letters []Stamp
		for at := start; at < end; at += Stamp(r.Int64N(int64(3*60*minute))) + 1 {
			letters = append(letters, at)
		}
		type device struct {
			c       Clock
			d       *Replica
			fetched int
		}
		run := func(x *device, now Stamp) {
			for ; x.fetched < len(letters) && letters[x.fetched] <= now; x.fetched++ {
				id := vEnv(fmt.Sprint(x.fetched))
				x.d.ReceiveLetter(now, id, clockHead(fmt.Sprint(x.fetched)))
				x.d.Fetched(id, letters[x.fetched])
				x.d.Hold(id)
			}
			x.d.ShowArrivedBefore(now, x.c.ShowsBefore(now, loc))
			s, at := schedule(now)
			// Take, then run: a time of the new schedule that came since
			// the owner chose it is carried out at once.
			for _, due := range []Stamp{x.c.Take(now, loc, s, at), x.c.Run(now, loc)} {
				if due > 0 {
					x.d.Deliver(now, due)
				}
			}
			x.d.ShowArrivedBefore(now, x.c.ShowsBefore(now, loc))
		}
		onTime := &device{c: Clock{Schedule: sch, Since: start, Chosen: start}, d: NewReplica()}
		late := &device{c: Clock{Schedule: sch, Since: start, Chosen: start}, d: NewReplica()}
		onNow, now := start, start
		for now < end {
			now += Stamp(r.Int64N(int64(10*60*minute))) + 1
			// The device on time runs at every moment a delivery hour
			// comes, and when the owner chooses the new schedule on it.
			for {
				at := onTime.c.Next(onNow, loc)
				if chosen > onNow && chosen < at {
					at = chosen
				}
				if at > now {
					break
				}
				onNow = at
				run(onTime, at)
			}
			onNow = now
			run(onTime, now)
			run(late, now)
			if late.c.Last != onTime.c.Last || late.c.Next(now, loc) != onTime.c.Next(now, loc) {
				t.Fatalf("seed %d at %d: the late device has last %d and next %d, the one on time %d and %d", seed, now, late.c.Last, late.c.Next(now, loc), onTime.c.Last, onTime.c.Next(now, loc))
			}
			if late.c.Last > 0 && now > late.c.Last+10*minute {
				lateRuns++
			}
			for i := range late.fetched {
				id := vEnv(fmt.Sprint(i))
				if late.d.Hidden[id] != onTime.d.Hidden[id] || late.d.Hidden[id] != (letters[i] >= late.c.Last) {
					t.Fatalf("seed %d at %d: letter accepted at %d held %v on the late device, %v on the one on time, last %d", seed, now, letters[i], late.d.Hidden[id], onTime.d.Hidden[id], late.c.Last)
				}
				if late.d.Hidden[id] && late.c.Last > 0 {
					held++
				}
			}
		}
	}
	if lateRuns == 0 || held == 0 {
		t.Fatalf("nothing checked: %d late runs, %d letters held", lateRuns, held)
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
// carries out 8:00: the letter that reached the post office in the night
// shows now and is marked shown. The one that reached it at 8:02 waits for
// 9:00, the next delivery hour, as on the owner's other devices.
func TestLateRunShowsTheNight(t *testing.T) {
	loc := zone(t, "Europe/Bratislava")
	c := Clock{Schedule: Hourly(8, 21), Since: localAt(loc, 3, 1, 12, 0, 0)}
	d := NewReplica()
	if c.Run(localAt(loc, 3, 1, 21, 1, 0), loc) != localAt(loc, 3, 1, 21, 0, 0) {
		t.Fatal("21:00 did not come")
	}
	kA := testKey("alice")
	now, eight, nine := localAt(loc, 3, 2, 8, 5, 0), localAt(loc, 3, 2, 8, 0, 0), localAt(loc, 3, 2, 9, 0, 0)
	if due := c.Due(now, loc); due != eight {
		t.Fatalf("due at 8:05: %d", due)
	}
	// The fetch: a letter of the night, and one of 8:02.
	for label, accepted := range map[string]Stamp{"N1": localAt(loc, 3, 2, 2, 0, 0), "N2": localAt(loc, 3, 2, 8, 2, 0)} {
		d.ReceiveLetter(now+1000, vEnv(label), letterHead(t, alice, kA, 1, label))
		d.Fetched(vEnv(label), accepted)
		d.Hold(vEnv(label))
	}
	if c.Run(now, loc) != eight || c.Last != eight {
		t.Fatalf("8:00 was not carried out: last %d", c.Last)
	}
	if got := d.Deliver(now, eight); !slices.Equal(got, []EnvelopeID{vEnv("N1")}) {
		t.Fatalf("8:00 showed %x", got)
	}
	if !d.State.Letters[vEnv("N1")].Shown {
		t.Fatal("the letter of the night is not marked shown")
	}
	if _, ok := d.View().Letter(vEnv("N1")); !ok {
		t.Fatal("the letter of the night waits")
	}
	if _, ok := d.View().Letter(vEnv("N2")); ok {
		t.Fatal("the letter of 8:02 shows before 9:00")
	}
	if next := c.Next(now+60_000, loc); next != nine {
		t.Fatalf("next after 8:06: %d", next)
	}
	if c.Run(nine, loc) != nine {
		t.Fatal("9:00 did not come")
	}
	d.Deliver(nine, nine)
	if _, ok := d.View().Letter(vEnv("N2")); !ok {
		t.Fatal("the letter of 8:02 waits after 9:00")
	}
}

// A letter the device got after it carried out the delivery hour that
// shows it, such as one that reached the post office at 7:55 and came by
// sync at 8:40, shows at once and is marked shown, so that every other
// own device shows it at once too; one that came after 8:00 is held.
// What the device holds without the letter it cannot date: the delivery
// hour shows it.
func TestHeldLettersByTheirArrival(t *testing.T) {
	loc := zone(t, "Europe/Bratislava")
	c := Clock{Schedule: Hourly(8, 21), Since: localAt(loc, 3, 1, 12, 0, 0)}
	eight := localAt(loc, 3, 2, 8, 0, 0)
	c.Run(localAt(loc, 3, 2, 8, 5, 0), loc)
	kA := testKey("alice")
	a := NewReplica()
	a.ReceiveLetter(localAt(loc, 3, 2, 7, 55, 0), vEnv("E1"), letterHead(t, alice, kA, 1, "E1"))
	a.ReceiveLetter(localAt(loc, 3, 2, 8, 10, 0), vEnv("E2"), letterHead(t, alice, kA, 2, "E2"))
	b := NewReplica()
	b.SyncFrom(a.State)
	at := localAt(loc, 3, 2, 8, 40, 0)
	b.ShowArrivedBefore(at, c.ShowsBefore(at, loc))
	if b.Hidden[vEnv("E1")] || !b.Hidden[vEnv("E2")] {
		t.Fatalf("held: E1 %v, E2 %v", b.Hidden[vEnv("E1")], b.Hidden[vEnv("E2")])
	}
	if !b.State.Letters[vEnv("E1")].Shown || b.State.Letters[vEnv("E2")].Shown {
		t.Fatalf("marked shown: E1 %v, E2 %v", b.State.Letters[vEnv("E1")].Shown, b.State.Letters[vEnv("E2")].Shown)
	}
	// The mark reaches a device that dates the letter later, by its
	// received: a third device that got E1 only from b after 8:00
	// shows it at once.
	late := NewReplica()
	late.SyncFrom(b.State)
	if late.Hidden[vEnv("E1")] {
		t.Fatal("a letter shown at once on another device is held")
	}
	b.Hidden[vEnv("X")] = true // a claim whose letter has not arrived
	if got := b.Deliver(eight+60*minute, eight+60*minute); !slices.Equal(got, []EnvelopeID{vEnv("E2")}) || b.Hidden[vEnv("X")] {
		t.Fatalf("9:00 showed %x, X held %v", got, b.Hidden[vEnv("X")])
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
	for _, now := range []Stamp{localAt(loc, 3, 2, 7, 58, 0), localAt(loc, 3, 2, 8, 0, 30)} {
		if due := c.Run(now, loc); due != 0 {
			t.Fatalf("delivery hour %d again at %d", due, now)
		}
		if next := c.Next(now, loc); next != localAt(loc, 3, 2, 19, 0, 0) {
			t.Fatalf("next %d at %d", next, now)
		}
	}
}

// Changing the time zone over and over never brings a delivery hour
// sooner than an hour after the time of the last one, and the hours return
// to the schedule's own times after one that waits.
func TestZoneChangesBringNoExtraDelivery(t *testing.T) {
	home, far := zone(t, "Europe/Vienna"), zone(t, "Asia/Kolkata")
	c := Clock{Schedule: Hourly(8, 21), Since: localAt(home, 3, 1, 12, 0, 0)}
	if c.Run(localAt(home, 3, 2, 8, 1, 0), home) != localAt(home, 3, 2, 8, 0, 0) {
		t.Fatal("8:00 did not come")
	}
	// 8:30 in Vienna is 13:00 in Kolkata.
	if due := c.Run(localAt(home, 3, 2, 8, 30, 0), far); due != 0 {
		t.Fatalf("a delivery 30 minutes after the last: %d", due)
	}
	if next := c.Next(localAt(home, 3, 2, 8, 30, 0), far); next != localAt(home, 3, 2, 9, 0, 0) {
		t.Fatalf("next %d", next)
	}
	if due := c.Run(localAt(home, 3, 2, 8, 50, 0), home); due != 0 {
		t.Fatalf("back home: a delivery 50 minutes after the last: %d", due)
	}
	// In Kolkata at 9:00 in Vienna: 13:00 there waited, and the next is 14:00 there.
	if due := c.Run(localAt(home, 3, 2, 9, 0, 0), far); due != localAt(far, 3, 2, 13, 0, 0) {
		t.Fatalf("13:00 in Kolkata did not come at 13:30: %d", due)
	}
	if next := c.Next(localAt(home, 3, 2, 9, 0, 0), far); next != localAt(far, 3, 2, 14, 0, 0) {
		t.Fatalf("next %d, not 14:00 in Kolkata", next)
	}
}

// In the vectors, the phone that runs late carries out the same delivery
// hours as the Mac that runs on time, shows the same letters at each, and
// has the same next one.
func TestTwoDevicesOfTheVectorsAgree(t *testing.T) {
	clock, _, err := scheduleVectors().run()
	if err != nil {
		t.Fatal(err)
	}
	byHour := func(name string) map[Stamp]DeliveryHours {
		out := map[Stamp]DeliveryHours{}
		for _, h := range clock[name] {
			if h.Due > 0 {
				out[h.Due] = h
			}
		}
		return out
	}
	mac, phone := byHour("two-devices-the-mac-on-time"), byHour("two-devices-the-phone-late")
	if len(phone) != 3 || len(mac) != 3 {
		t.Fatalf("%d and %d delivery hours", len(mac), len(phone))
	}
	for due, p := range phone {
		if m, ok := mac[due]; !ok || !slices.Equal(m.Delivered, p.Delivered) || m.Next != p.Next {
			t.Fatalf("at %d the Mac shows %v, next %d; the phone %v, next %d", due, m.Delivered, m.Next, p.Delivered, p.Next)
		}
	}
}

// A letter that waited a day at the post office shows as soon as a device
// takes it, and on the owner's other devices by its mark. One the device
// holds already waits for its hour, however old it grows, and one that
// another device showed is not marked again.
func TestShowOverdue(t *testing.T) {
	const minute = Stamp(60_000)
	now := VectorTime
	d := NewReplica()
	fetch := func(name string, accepted Stamp) EnvelopeID {
		id := vEnv(name)
		d.ReceiveLetter(now, id, clockHead(name))
		d.Fetched(id, accepted)
		d.Hold(id)
		return id
	}
	held := fetch("held", now-WaitedLong+10*minute)
	now += 20 * minute
	young, old, exact := fetch("young", now-WaitedLong+1), fetch("old", now-3*WaitedLong), fetch("exact", now-WaitedLong)
	got := d.ShowOverdue(now, []EnvelopeID{young, old, exact})
	want := []EnvelopeID{old, exact}
	slices.SortFunc(want, func(a, b EnvelopeID) int { return bytes.Compare(a[:], b[:]) })
	if !slices.Equal(got, want) {
		t.Fatalf("shown %v, want %v", got, want)
	}
	for id, shows := range map[EnvelopeID]bool{held: false, young: false, old: true, exact: true} {
		if d.Hidden[id] == shows || d.State.Letters[id].Shown != shows {
			t.Errorf("letter %x: hidden %v, marked shown %v", id, d.Hidden[id], d.State.Letters[id].Shown)
		}
	}
	if again := d.ShowOverdue(now, []EnvelopeID{old, exact}); len(again) != 0 {
		t.Errorf("shown again: %v", again)
	}
	// Another device learns it by the mark, though its own copy is not old
	// by its received.
	other := NewReplica()
	other.Merge(d.State)
	if !other.ShownElsewhere(old) || other.ShownElsewhere(young) {
		t.Error("the mark did not travel")
	}
}
