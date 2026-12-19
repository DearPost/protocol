package kt

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// replaced returns a certificate that gives the id of c to another device
// key, as whoever holds the identity key can make.
func replaced(t *testing.T, identity *dearpost.SigningKey, c dearpost.DeviceCertificate) dearpost.DeviceCertificate {
	t.Helper()
	key, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	c.DeviceKey = key.Public()
	if err := c.Sign(identity); err != nil {
		t.Fatal(err)
	}
	return c
}

// setDevice changes a device of the person's next records; those made
// before keep theirs.
func (p *person) setDevice(i int, c dearpost.DeviceCertificate) {
	p.devices = slices.Clone(p.devices)
	p.devices[i] = c
}

// The owner's monitor reports a device id that stands for another device
// than before like a device nobody knows, at once, although the owner's
// devices know the id (section 16.8).
func TestMonitorReportsReplacedDevice(t *testing.T) {
	type want struct {
		added bool
		id    func(second *dearpost.Device, anna *person) []byte
	}
	second := func(d *dearpost.Device, _ *person) []byte { return d.ID }
	for name, c := range map[string]struct {
		next func(second *dearpost.Device, anna *person) dearpost.AddressRecord
		want want
	}{
		"another key for this device": {func(d *dearpost.Device, anna *person) dearpost.AddressRecord {
			anna.setDevice(0, replaced(t, anna.identity, anna.devices[0]))
			return anna.next(t)
		}, want{true, func(_ *dearpost.Device, anna *person) []byte { return anna.dev.ID }}},
		"another key for a sibling": {func(d *dearpost.Device, anna *person) dearpost.AddressRecord {
			anna.setDevice(1, replaced(t, anna.identity, anna.devices[1]))
			return anna.next(t)
		}, want{true, second}},
		"a sibling gone without being revoked": {func(d *dearpost.Device, anna *person) dearpost.AddressRecord {
			anna.devices = anna.devices[:1]
			return anna.next(t)
		}, want{false, second}},
	} {
		f, anna, v, owner := monitored(t)
		d, err := dearpost.NewDevice(anna.address, anna.identity, f.now)
		if err != nil {
			t.Fatal(err)
		}
		owner.KnownDevice = func(id []byte) bool { return bytes.Equal(id, anna.dev.ID) || bytes.Equal(id, d.ID) }
		f.log.put(anna.next(t, d.Cert))
		f.tick()
		if ev, err := v.VerifyHistory(owner, 1, f.log.history(anna.address, 1)); err != nil || len(alarmsOf(ev)) != 0 || !hasEvent(ev, EventDeviceAdded) {
			t.Fatalf("%s: the sibling: %v %+v", name, err, ev)
		}
		f.log.put(c.next(d, anna))
		f.tick()
		// The version a device uploads itself is not reported back to it;
		// this one came from elsewhere.
		ev, err := v.VerifyHistory(owner, 2, f.log.history(anna.address, 2))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		al := alarmsOf(ev)
		if len(al) != 1 || al[0].Kind != AlarmUnknownDevice || al[0].Version != 3 || !bytes.Equal(al[0].DeviceID, c.want.id(d, anna)) {
			t.Fatalf("%s: alarms %+v", name, al)
		}
		if err := VerifyEvidence(*al[0].Evidence, f.key.Public()); err != nil {
			t.Fatalf("%s: evidence: %v", name, err)
		}
		if hasEvent(ev, EventDeviceAdded) != c.want.added {
			t.Fatalf("%s: events %+v", name, ev)
		}
		// Reported once: the next check starts after it.
		f.tick()
		if ev, err := v.VerifyHistory(owner, 3, f.log.history(anna.address, 3)); err != nil || len(ev) != 0 {
			t.Fatalf("%s: the next check: %v %+v", name, err, ev)
		}
	}
}

// Confirming a device moves its active_from and is no news; revoking one
// and leaving its certificate out is a revocation and nothing more.
func TestMonitorAllowedChanges(t *testing.T) {
	f, anna, v, owner := monitored(t)
	owner.KnownDevice = func([]byte) bool { return true }
	d, err := dearpost.NewDevice(anna.address, anna.identity, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetActiveFrom(uint64(f.now.Add(24 * time.Hour).Unix())); err != nil {
		t.Fatal(err)
	}
	f.log.put(anna.next(t, d.Cert))
	f.tick()
	if err := d.SetActiveFrom(uint64(f.now.Unix())); err != nil {
		t.Fatal(err)
	}
	anna.setDevice(1, d.Cert)
	f.log.put(anna.next(t))
	f.tick()
	last, err := dearpost.NewRecord(anna.identity, anna.address, 4, anna.devices[:1], [][]byte{d.ID})
	if err != nil {
		t.Fatal(err)
	}
	f.log.put(last)
	f.tick()
	ev, err := v.VerifyHistory(owner, 1, f.log.history(anna.address, 1))
	if err != nil || len(ev) != 2 || ev[0].Kind != EventDeviceAdded || ev[1].Kind != EventDeviceRevoked {
		t.Fatalf("%v %+v", err, ev)
	}
}

// A sender's client notices that a device id of a contact stands for
// another device than in the version it verified before, also across
// versions it did not see, and accepts the record only once it said so.
func TestLookupReportsReplacedDevice(t *testing.T) {
	f := newFixture(t)
	anna := newPerson(t, "anna@example.org", f.now)
	d, err := dearpost.NewDevice(anna.address, anna.identity, f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.log.put(anna.next(t, d.Cert))
	f.tick()
	v := f.verifier()
	look := func() *Verified {
		t.Helper()
		rec, p := f.log.lookup(anna.address, v.Since(anna.address))
		res, err := v.VerifyLookup(anna.address, rec, p)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if r := look(); len(r.ChangedDevices) != 0 {
		t.Fatalf("first lookup: %x", r.ChangedDevices)
	}
	// Two versions later, after the state was stored and loaded again.
	f.log.put(anna.next(t))
	f.tick()
	anna.setDevice(1, replaced(t, anna.identity, anna.devices[1]))
	f.log.put(anna.next(t))
	f.tick()
	data, err := v.Export()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Import(data); err != nil {
		t.Fatal(err)
	}
	if r := look(); len(r.ChangedDevices) != 1 || !bytes.Equal(r.ChangedDevices[0], d.ID) {
		t.Fatalf("a replaced device: %x", r.ChangedDevices)
	}
	if r := look(); len(r.ChangedDevices) != 0 {
		t.Fatalf("reported again: %x", r.ChangedDevices)
	}
	// Dropping a device without revoking it would let its id come back.
	anna.devices = anna.devices[:1]
	f.log.put(anna.next(t))
	f.tick()
	if r := look(); len(r.ChangedDevices) != 1 {
		t.Fatalf("a lost device: %x", r.ChangedDevices)
	}
	// Another identity key is a change of its own.
	f.log.put(rebind(t, anna, f.now))
	f.tick()
	if r := look(); len(r.ChangedDevices) != 0 {
		t.Fatalf("another identity: %x", r.ChangedDevices)
	}
}
